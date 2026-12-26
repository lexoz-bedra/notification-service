"""Схемы данных, справочник событий и функции маскирования ПДн по 152-ФЗ.

Обозначение документа по ГОСТ 19.401-78: RU.ИТМО.450304-01 12 01.
Назначение модуля: контракты REST API (Pydantic v2), перечислимые типы каналов
и статусов, справочник из 7 разрешённых транзакционных событий и маскирование ПДн.
Авторы: В. О. Рудникова (К3443), В. Д. Александров (К3442), П. Д. Олейник (К3443).
Год разработки: 2026.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from datetime import datetime
from enum import Enum
from typing import Any, Literal
from uuid import UUID

from pydantic import BaseModel, Field


class Channel(str, Enum):
    """Поддерживаемые каналы доставки транзакционных уведомлений."""

    PUSH = "push"
    SMS = "sms"
    EMAIL = "email"


class NotificationStatus(str, Enum):
    """Статусы жизненного цикла уведомления по разделу 3.2 ТП и ГОСТ 19.505-79."""

    CREATED = "created"
    SENT = "sent"
    DELIVERED = "delivered"
    FAILED = "failed"


@dataclass(frozen=True, slots=True)
class EventTypeSpec:
    """Описание типа транзакционного события из справочника event_types."""

    code: str
    name: str
    category: str
    is_mandatory: bool
    rate_limit_per_hour: int | None
    queue_name: str
    sla_seconds: int


# Справочник ровно 7 разрешённых транзакционных типов событий версии 1.0 (ЛР 5 / ЛР 6)
EVENT_TYPE_CATALOG: dict[str, EventTypeSpec] = {
    "security.new_device_login": EventTypeSpec(
        "security.new_device_login", "Вход с нового устройства", "Безопасность", True, None, "notifications.security", 5
    ),
    "security.credentials_changed": EventTypeSpec(
        "security.credentials_changed", "Изменение пароля, телефона или email", "Безопасность", True, None, "notifications.security", 5
    ),
    "bonus.accrued": EventTypeSpec(
        "bonus.accrued", "Начисление бонусов", "Бонусный счёт", False, 3, "notifications.standard", 10
    ),
    "bonus.debited": EventTypeSpec(
        "bonus.debited", "Списание бонусов", "Бонусный счёт", False, 3, "notifications.standard", 10
    ),
    "bonus.expiring_soon": EventTypeSpec(
        "bonus.expiring_soon", "Предстоящее сгорание бонусов", "Бонусный счёт", False, 3, "notifications.standard", 10
    ),
    "order.status_changed": EventTypeSpec(
        "order.status_changed", "Изменение статуса заказа", "Заказы", False, 3, "notifications.standard", 10
    ),
    "order.electronic_receipt": EventTypeSpec(
        "order.electronic_receipt", "Электронный чек", "Заказы и чеки", False, 3, "notifications.standard", 10
    ),
}


class EventRequest(BaseModel):
    """Входной запрос приёма события от внутренней системы (POST /api/v1/events)."""

    event_id: UUID = Field(..., description="Уникальный UUID события для идемпотентности.")
    event_type: str = Field(..., min_length=3, max_length=64)
    client_id: UUID = Field(..., description="Идентификатор клиента розничной сети.")
    source_system: str = Field(..., min_length=2, max_length=64)
    occurred_at: datetime = Field(..., description="Время возникновения события (ISO 8601).")
    payload: dict[str, Any] = Field(default_factory=dict)


class EventAcceptedResponse(BaseModel):
    """Ответ сервиса на принятое или дублирующееся событие."""

    status: Literal["accepted", "duplicate_ignored"]
    event_id: UUID
    queue: str | None = None
    received_at: datetime
    notification_id: UUID | None = None


class PreferenceUpdateRequest(BaseModel):
    """Запрос на изменение настроек уведомлений клиента."""

    event_type: str = Field(..., min_length=3, max_length=64)
    primary_channel: Channel
    fallback_channel: Channel | None = None
    enabled: bool = True


class TemplateUpdateRequest(BaseModel):
    """Запрос администратора на горячее обновление шаблона Jinja2 без редеплоя."""

    event_type: str = Field(..., min_length=3, max_length=64)
    channel: Channel
    subject_tpl: str = Field(default="", max_length=200)
    body_tpl: str = Field(..., min_length=1, max_length=2000)
    updated_by: str = Field(..., min_length=2, max_length=64)


class DeliveryAttemptRecord(BaseModel):
    """Запись об одной попытке передачи уведомления внешнему провайдеру."""

    attempt_no: int = Field(..., ge=1, le=5)
    channel: Channel
    provider_name: str
    provider_code: str
    error_message: str | None = None
    attempted_at: datetime


class NotificationRecord(BaseModel):
    """Запись истории уведомлений с маскированными ПДн и журналом попыток."""

    notification_id: UUID
    event_id: UUID
    client_id: UUID
    event_type: str
    channel: Channel
    recipient_masked: str
    rendered_preview_masked: str
    status: NotificationStatus
    error_code: str | None = None
    attempts_count: int = 0
    fallback_used: bool = False
    attempts: list[DeliveryAttemptRecord] = Field(default_factory=list)
    created_at: datetime
    sent_at: datetime | None = None
    delivered_at: datetime | None = None


def mask_phone(phone: str) -> str:
    """Маскирует номер телефона клиента по 152-ФЗ в формат ``+7 (9**) ***-45-67``."""
    digits = re.sub(r"\D", "", phone)
    if len(digits) == 11 and digits[0] in ("7", "8"):
        return f"+7 ({digits[1]}**) ***-{digits[7:9]}-{digits[9:11]}"
    return f"***-{digits[-4:-2]}-{digits[-2:]}" if len(digits) >= 4 else "***"


def mask_email(email: str) -> str:
    """Маскирует адрес электронной почты по 152-ФЗ в формат ``a***v@mail.ru``."""
    if "@" not in email:
        return "***"
    local, domain = email.split("@", 1)
    if len(local) <= 1:
        return f"{local[:1] or '*'}***@{domain}"
    return f"{local[0]}***{local[-1]}@{domain}"


def mask_push_token(token: str) -> str:
    """Маскирует push-токен устройства, сохраняя 4 последних символа."""
    clean = token.strip()
    return f"device:**{clean[-4:]}" if len(clean) > 4 else "device:****"
