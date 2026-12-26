"""Диспетчер маршрутизации, адаптеры каналов и бизнес-логика доставки уведомлений.

Обозначение документа по ГОСТ 19.401-78: RU.ИТМО.450304-01 12 01.
Назначение модуля: интерфейс ChannelAdapter, адаптеры Push/SMS/Email, проверка
справочника 7 событий, идемпотентность, согласие 152-ФЗ, защита уведомлений
безопасности, rate-limit, рендеринг Jinja2, ретраи, fallback и очередь DLQ.
Авторы: В. О. Рудникова (К3443), В. Д. Александров (К3442), П. Д. Олейник (К3443).
Год разработки: 2026.
"""

from __future__ import annotations

from abc import ABC, abstractmethod
from collections import defaultdict, deque
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Any
from uuid import UUID, uuid4

from jinja2.sandbox import SandboxedEnvironment

from app.schemas import (
    EVENT_TYPE_CATALOG, Channel, DeliveryAttemptRecord, EventAcceptedResponse,
    EventRequest, NotificationRecord, NotificationStatus, PreferenceUpdateRequest,
    TemplateUpdateRequest, mask_email, mask_phone, mask_push_token,
)


class ServiceError(Exception):
    """Базовое доменное исключение сервиса уведомлений."""

    def __init__(self, error_code: str, message: str) -> None:
        super().__init__(message)
        self.error_code = error_code
        self.message = message


class MarketingEventRejectedError(ServiceError):
    """Отказ при попытке передать рекламное или незарегистрированное событие."""

    def __init__(self, event_id: UUID, event_type: str) -> None:
        self.event_id = event_id
        super().__init__("MARKETING_EVENT_REJECTED", f"Тип '{event_type}' отсутствует в справочнике")


class SecurityLockedError(ServiceError):
    """Отказ при попытке отключить обязательное уведомление безопасности."""

    def __init__(self, event_type: str) -> None:
        super().__init__("ERR_SECURITY_LOCKED", f"Уведомление '{event_type}' отключению не подлежит")


class ClientNotFoundError(ServiceError):
    """Отказ при обращении к незарегистрированному идентификатору клиента."""

    def __init__(self, client_id: UUID) -> None:
        super().__init__("ERR_CLIENT_NOT_FOUND", f"Клиент {client_id} не найден")


class ChannelAdapter(ABC):
    """Унифицированный интерфейс адаптера внешнего провайдера канала."""

    provider_name: str = "generic"

    def __init__(self, fail_times: int = 0, permanent_error: str | None = None) -> None:
        """Настраивает симуляцию временных (fail_times) или постоянных отказов."""
        self.fail_times = fail_times
        self.permanent_error = permanent_error
        self.calls_count = 0

    @abstractmethod
    def send(self, recipient: str, subject: str, body: str) -> tuple[bool, str, str | None]:
        """Отправляет уведомление провайдеру; возвращает (ok, provider_code, error)."""

    def _simulate(self) -> tuple[bool, str, str | None]:
        """Симулирует ответ шлюза для тестирования ретраев, fallback и DLQ."""
        self.calls_count += 1
        if self.permanent_error:
            return False, self.permanent_error, f"Постоянный отказ {self.provider_name}"
        if self.calls_count <= self.fail_times:
            return False, "ERR_PROVIDER_UNAVAILABLE", f"Таймаут {self.provider_name}"
        return True, "200_OK", None


class PushAdapter(ChannelAdapter):
    """Адаптер push-уведомлений (FCM / APNs)."""
    provider_name = "fcm-apns-gateway"

    def send(self, recipient: str, subject: str, body: str) -> tuple[bool, str, str | None]:
        """Передаёт push-уведомление в мобильный шлюз."""
        return self._simulate()


class SmsAdapter(ChannelAdapter):
    """Адаптер SMS-шлюза розничной сети."""
    provider_name = "retail-sms-gw"

    def send(self, recipient: str, subject: str, body: str) -> tuple[bool, str, str | None]:
        """Передаёт SMS-сообщение на номер телефона клиента."""
        return self._simulate()


class EmailAdapter(ChannelAdapter):
    """Адаптер SMTP-сервера транзакционной почты."""
    provider_name = "smtp-relay"

    def send(self, recipient: str, subject: str, body: str) -> tuple[bool, str, str | None]:
        """Передаёт электронное письмо через SMTP-шлюз."""
        return self._simulate()


@dataclass
class ClientProfile:
    """Профиль клиента розничной сети с меткой согласия по 152-ФЗ."""

    client_id: UUID
    phone: str
    email: str
    push_token: str
    consent_service_at: datetime | None


@dataclass
class ClientPreference:
    """Индивидуальные настройки каналов и активности для типа уведомления."""

    primary_channel: Channel = Channel.PUSH
    fallback_channel: Channel | None = Channel.SMS
    enabled: bool = True


@dataclass
class TemplateEntry:
    """Версионируемый шаблон сообщения Jinja2."""

    template_id: str
    event_type: str
    channel: Channel
    version: int
    subject_tpl: str
    body_tpl: str
    updated_by: str = "system"
    updated_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))


class NotificationDispatcher:
    """Ядро маршрутизации, проверки ограничений, рендеринга, ретраев и DLQ."""

    MAX_ATTEMPTS: int = 5
    RETRY_INTERVALS_SEC: tuple[int, ...] = (10, 30, 90, 270)
    RATE_LIMIT_WINDOW: timedelta = timedelta(hours=1)

    def __init__(self) -> None:
        """Инициализирует адаптеры, песочницу Jinja2 и хранилища прототипа."""
        self._jinja = SandboxedEnvironment(autoescape=True)
        self.adapters: dict[Channel, ChannelAdapter] = {
            Channel.PUSH: PushAdapter(), Channel.SMS: SmsAdapter(), Channel.EMAIL: EmailAdapter(),
        }
        self.clients: dict[UUID, ClientProfile] = {}
        self.preferences: dict[tuple[UUID, str], ClientPreference] = {}
        self.templates: dict[tuple[str, Channel], TemplateEntry] = {}
        self.processed_events: dict[UUID, EventAcceptedResponse] = {}
        self.notifications: list[NotificationRecord] = []
        self.dlq: list[NotificationRecord] = []
        self._rate_history: dict[tuple[UUID, str], deque[datetime]] = defaultdict(deque)
        self._seed_default_templates()

    def _seed_default_templates(self) -> None:
        """Создаёт базовые шаблоны Jinja2 для всех 7 разрешённых событий."""
        defaults = {
            "security.new_device_login": ("Вход с нового устройства", "Вход в ЛК с устройства {{ device | default('неизвестно') }}."),
            "security.credentials_changed": ("Смена данных", "Изменены учётные данные ({{ field | default('пароль') }})."),
            "bonus.accrued": ("Начисление бонусов", "Начислено {{ amount | default(0) }} бонусов. Баланс: {{ balance | default(0) }}."),
            "bonus.debited": ("Списание бонусов", "Списано {{ amount | default(0) }} бонусов. Остаток: {{ balance | default(0) }}."),
            "bonus.expiring_soon": ("Сгорание бонусов", "Через {{ days | default(3) }} дн. сгорит {{ amount | default(0) }} бонусов."),
            "order.status_changed": ("Статус заказа", "Заказ {{ order_id | default('—') }}: статус «{{ status | default('обновлён') }}»."),
            "order.electronic_receipt": ("Электронный чек", "Чек № {{ receipt_number | default('—') }} на сумму {{ total | default(0) }} руб."),
        }
        for code, (subj, body) in defaults.items():
            for ch in Channel:
                self.templates[(code, ch)] = TemplateEntry(f"tpl-{code}-{ch.value}", code, ch, 1, subj, body)

    def register_client(self, profile: ClientProfile) -> None:
        """Регистрирует профиль клиента в хранилище диспетчера."""
        self.clients[profile.client_id] = profile

    def update_template(self, template_id: str, req: TemplateUpdateRequest) -> TemplateEntry:
        """Обновляет шаблон Jinja2 в горячем кэше без перезапуска сервиса."""
        if req.event_type not in EVENT_TYPE_CATALOG:
            raise ServiceError("ERR_UNKNOWN_EVENT_TYPE", f"Неизвестный тип события: {req.event_type}")
        self._jinja.from_string(req.subject_tpl)
        self._jinja.from_string(req.body_tpl)
        key = (req.event_type, req.channel)
        ver = (self.templates[key].version + 1) if key in self.templates else 1
        entry = TemplateEntry(template_id, req.event_type, req.channel, ver, req.subject_tpl, req.body_tpl, req.updated_by)
        self.templates[key] = entry
        return entry

    def update_preference(self, client_id: UUID, req: PreferenceUpdateRequest) -> ClientPreference:
        """Обновляет каналы и статус типа уведомления с защитой категории безопасности."""
        if client_id not in self.clients:
            raise ClientNotFoundError(client_id)
        spec = EVENT_TYPE_CATALOG.get(req.event_type)
        if spec is None:
            raise ServiceError("ERR_UNKNOWN_EVENT_TYPE", f"Неизвестный тип события: {req.event_type}")
        if spec.is_mandatory and not req.enabled:
            raise SecurityLockedError(req.event_type)
        if req.fallback_channel and req.fallback_channel == req.primary_channel:
            raise ServiceError("ERR_INVALID_CHANNELS", "Основной и резервный каналы должны различаться")
        pref = ClientPreference(req.primary_channel, req.fallback_channel, True if spec.is_mandatory else req.enabled)
        self.preferences[(client_id, req.event_type)] = pref
        return pref

    def _recipient(self, client: ClientProfile, ch: Channel) -> tuple[str, str]:
        """Возвращает пару (открытый контакт, маскированный контакт по 152-ФЗ)."""
        if ch == Channel.PUSH:
            return client.push_token, mask_push_token(client.push_token)
        if ch == Channel.SMS:
            return client.phone, mask_phone(client.phone)
        return client.email, mask_email(client.email)

    def _render(self, event_type: str, ch: Channel, payload: dict[str, Any]) -> tuple[str, str]:
        """Рендерит тему и текст уведомления в SandboxedEnvironment."""
        tpl = self.templates[(event_type, ch)]
        return (
            self._jinja.from_string(tpl.subject_tpl).render(**payload),
            self._jinja.from_string(tpl.body_tpl).render(**payload),
        )

    def _within_rate_limit(self, client_id: UUID, event_type: str, limit: int, now: datetime) -> bool:
        """Проверяет скользящее часовое окно (не более 3 уведомлений одного типа)."""
        bucket = self._rate_history[(client_id, event_type)]
        cutoff = now - self.RATE_LIMIT_WINDOW
        while bucket and bucket[0] <= cutoff:
            bucket.popleft()
        if len(bucket) >= limit:
            return False
        bucket.append(now)
        return True

    def _deliver_channel(
        self, ch: Channel, recipient: str, subj: str, body: str,
        attempts: list[DeliveryAttemptRecord], start_ts: datetime,
    ) -> bool:
        """Выполняет до 5 попыток доставки с интервалами ретраев [10, 30, 90, 270] с."""
        adapter = self.adapters[ch]
        elapsed = 0
        for no in range(1, self.MAX_ATTEMPTS + 1):
            ok, code, err = adapter.send(recipient, subj, body)
            attempts.append(
                DeliveryAttemptRecord(
                    attempt_no=no, channel=ch, provider_name=adapter.provider_name,
                    provider_code=code, error_message=err, attempted_at=start_ts + timedelta(seconds=elapsed),
                )
            )
            if ok:
                return True
            if adapter.permanent_error:
                return False
            if no <= len(self.RETRY_INTERVALS_SEC):
                elapsed += self.RETRY_INTERVALS_SEC[no - 1]
        return False

    def _record_blocked(
        self, req: EventRequest, queue: str, ch: Channel, masked: str, err_code: str, ts: datetime,
    ) -> EventAcceptedResponse:
        """Фиксирует отклонённое по правилам (NO_CONSENT / RATE_LIMITED) уведомление."""
        nid = uuid4()
        self.notifications.append(
            NotificationRecord(
                notification_id=nid, event_id=req.event_id, client_id=req.client_id, event_type=req.event_type,
                channel=ch, recipient_masked=masked, rendered_preview_masked="",
                status=NotificationStatus.FAILED, error_code=err_code, created_at=ts,
            )
        )
        resp = EventAcceptedResponse(status="accepted", event_id=req.event_id, queue=queue, received_at=ts, notification_id=nid)
        self.processed_events[req.event_id] = resp
        return resp

    def process_event(self, req: EventRequest, now: datetime | None = None) -> EventAcceptedResponse:
        """Обрабатывает входящее событие: валидация, идемпотентность, 152-ФЗ, доставка и fallback."""
        ts = now or datetime.now(timezone.utc)
        spec = EVENT_TYPE_CATALOG.get(req.event_type)
        if spec is None:
            raise MarketingEventRejectedError(req.event_id, req.event_type)
        if req.event_id in self.processed_events:
            prev = self.processed_events[req.event_id]
            return EventAcceptedResponse(status="duplicate_ignored", event_id=req.event_id, queue=prev.queue, received_at=ts, notification_id=prev.notification_id)
        client = self.clients.get(req.client_id)
        if client is None:
            raise ClientNotFoundError(req.client_id)

        pref = self.preferences.get((req.client_id, req.event_type), ClientPreference())
        raw_rcpt, masked_rcpt = self._recipient(client, pref.primary_channel)
        if client.consent_service_at is None:
            return self._record_blocked(req, spec.queue_name, pref.primary_channel, masked_rcpt, "NO_CONSENT", ts)
        if not spec.is_mandatory and not pref.enabled:
            resp = EventAcceptedResponse(status="accepted", event_id=req.event_id, queue=spec.queue_name, received_at=ts)
            self.processed_events[req.event_id] = resp
            return resp
        if not spec.is_mandatory and spec.rate_limit_per_hour and not self._within_rate_limit(req.client_id, req.event_type, spec.rate_limit_per_hour, ts):
            return self._record_blocked(req, spec.queue_name, pref.primary_channel, masked_rcpt, "RATE_LIMITED", ts)

        attempts: list[DeliveryAttemptRecord] = []
        channel, masked, fallback_used = pref.primary_channel, masked_rcpt, False
        subj, body = self._render(req.event_type, channel, req.payload)
        delivered = self._deliver_channel(channel, raw_rcpt, subj, body, attempts, ts)

        # Переключение на резервный канал (fallback) при отказе основного
        if not delivered and pref.fallback_channel and pref.fallback_channel != pref.primary_channel:
            fallback_used, channel = True, pref.fallback_channel
            fb_raw, masked = self._recipient(client, channel)
            subj, body = self._render(req.event_type, channel, req.payload)
            delivered = self._deliver_channel(channel, fb_raw, subj, body, attempts, ts)

        nid, end_ts = uuid4(), (attempts[-1].attempted_at if attempts else ts)
        rec = NotificationRecord(
            notification_id=nid, event_id=req.event_id, client_id=req.client_id, event_type=req.event_type,
            channel=channel, recipient_masked=masked, rendered_preview_masked=body[:160],
            status=NotificationStatus.DELIVERED if delivered else NotificationStatus.FAILED,
            error_code=None if delivered else "ERR_PROVIDER_UNAVAILABLE", attempts_count=len(attempts),
            fallback_used=fallback_used, attempts=attempts, created_at=ts,
            sent_at=end_ts if delivered else None, delivered_at=end_ts if delivered else None,
        )
        self.notifications.append(rec)
        if not delivered:
            self.dlq.append(rec)
        resp = EventAcceptedResponse(status="accepted", event_id=req.event_id, queue=spec.queue_name, received_at=ts, notification_id=nid)
        self.processed_events[req.event_id] = resp
        return resp

    def get_notifications(
        self, client_id: UUID, from_dt: datetime | None = None, to_dt: datetime | None = None,
        limit: int = 20, offset: int = 0,
    ) -> tuple[list[NotificationRecord], int]:
        """Возвращает историю уведомлений клиента с фильтрацией по периоду и пагинацией."""
        items = [n for n in self.notifications if n.client_id == client_id]
        if from_dt:
            items = [n for n in items if n.created_at >= from_dt]
        if to_dt:
            items = [n for n in items if n.created_at <= to_dt]
        items.sort(key=lambda n: n.created_at, reverse=True)
        return items[offset : offset + limit], len(items)
