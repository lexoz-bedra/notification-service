"""Автоматизированные приёмочные тесты по Программе и методике испытаний (ПМИ).

Обозначение документа по ГОСТ 19.401-78: RU.ИТМО.450304-01 12 01.
Назначение модуля: проверка ключевых требований ПМИ (приём событий, отсечение
рекламы, идемпотентность, защита безопасности, согласие 152-ФЗ, rate-limit,
ретраи и fallback/DLQ, горячее обновление шаблонов и маскирование ПДн).
Авторы: В. О. Рудникова (К3443), В. Д. Александров (К3442), П. Д. Олейник (К3443).
Год разработки: 2026.
"""

from __future__ import annotations

from uuid import UUID, uuid4

import pytest
from fastapi.testclient import TestClient

from app import main as main_module
from app.dispatcher import ClientProfile, PushAdapter, SmsAdapter
from app.schemas import Channel, mask_email, mask_phone, mask_push_token


@pytest.fixture(autouse=True)
def reset_dispatcher() -> None:
    """Сбрасывает состояние диспетчера перед каждым тест-кейсом ПМИ."""
    main_module.dispatcher = main_module.create_default_dispatcher()


@pytest.fixture
def client() -> TestClient:
    """Возвращает тестовый HTTP-клиент FastAPI."""
    return TestClient(main_module.app)


def _event(
    event_type: str = "bonus.accrued",
    client_id: UUID = main_module.DEMO_CLIENT_ID,
    event_id: UUID | None = None,
    payload: dict | None = None,
) -> dict:
    """Формирует валидный JSON-запрос POST /api/v1/events."""
    return {
        "event_id": str(event_id or uuid4()),
        "event_type": event_type,
        "client_id": str(client_id),
        "source_system": "loyalty-service",
        "occurred_at": "2026-12-25T14:22:08+03:00",
        "payload": payload if payload is not None else {"amount": 120, "balance": 1540},
    }


def test_pmi_01_valid_event_accepted(client: TestClient) -> None:
    """ПМИ-01: приём валидного события (202 Accepted) и запись в историю."""
    resp = client.post("/api/v1/events", json=_event("bonus.accrued"))
    assert resp.status_code == 202
    assert resp.json()["status"] == "accepted"
    assert resp.json()["queue"] == "notifications.standard"
    items = client.get("/api/v1/notifications", params={"client_id": str(main_module.DEMO_CLIENT_ID)}).json()["items"]
    assert len(items) == 1 and items[0]["status"] == "delivered" and "120" in items[0]["rendered_preview_masked"]


def test_pmi_02_marketing_event_rejected(client: TestClient) -> None:
    """ПМИ-02: отклонение рекламного события (422 MARKETING_EVENT_REJECTED)."""
    body = _event("promo.black_friday")
    resp = client.post("/api/v1/events", json=body)
    assert resp.status_code == 422
    assert resp.json()["error_code"] == "MARKETING_EVENT_REJECTED"
    assert len(main_module.dispatcher.notifications) == 0


def test_pmi_03_idempotency_duplicate_ignored(client: TestClient) -> None:
    """ПМИ-03: повторный event_id возвращает 200 duplicate_ignored без дубликата."""
    eid = uuid4()
    assert client.post("/api/v1/events", json=_event(event_id=eid)).status_code == 202
    dup = client.post("/api/v1/events", json=_event(event_id=eid))
    assert dup.status_code == 200 and dup.json()["status"] == "duplicate_ignored"
    assert len(main_module.dispatcher.notifications) == 1


def test_pmi_04_security_notification_locked(client: TestClient) -> None:
    """ПМИ-04: запрет отключения уведомления безопасности (ERR_SECURITY_LOCKED)."""
    resp = client.put(
        f"/api/v1/clients/{main_module.DEMO_CLIENT_ID}/preferences",
        json={"event_type": "security.new_device_login", "primary_channel": "push", "fallback_channel": "sms", "enabled": False},
    )
    assert resp.status_code == 422 and resp.json()["error_code"] == "ERR_SECURITY_LOCKED"


def test_pmi_05_no_consent_152fz(client: TestClient) -> None:
    """ПМИ-05: отсутствие согласия 152-ФЗ переводит уведомление в failed (NO_CONSENT)."""
    cid = uuid4()
    main_module.dispatcher.register_client(ClientProfile(cid, "+79112344567", "c@mail.ru", "tok_no", None))
    assert client.post("/api/v1/events", json=_event(client_id=cid)).status_code == 202
    rec = main_module.dispatcher.notifications[0]
    assert rec.status.value == "failed" and rec.error_code == "NO_CONSENT"
    assert main_module.dispatcher.adapters[Channel.PUSH].calls_count == 0


def test_pmi_06_rate_limit_standard(client: TestClient) -> None:
    """ПМИ-06: 4-е однотипное сервисное уведомление за час получает RATE_LIMITED."""
    for _ in range(4):
        assert client.post("/api/v1/events", json=_event("bonus.accrued")).status_code == 202
    recs = main_module.dispatcher.notifications
    assert [r.status.value for r in recs[:3]] == ["delivered", "delivered", "delivered"]
    assert recs[3].status.value == "failed" and recs[3].error_code == "RATE_LIMITED"


def test_pmi_07_security_bypasses_rate_limit(client: TestClient) -> None:
    """ПМИ-07: уведомления безопасности не ограничиваются лимитом 3 в час."""
    for i in range(5):
        r = client.post("/api/v1/events", json=_event("security.new_device_login", payload={"device": f"iPhone {i}"}))
        assert r.status_code == 202 and r.json()["queue"] == "notifications.security"
    assert all(r.status.value == "delivered" for r in main_module.dispatcher.notifications)


def test_pmi_08_retries_fallback_and_dlq(client: TestClient) -> None:
    """ПМИ-08: 5 сбоев Push включают fallback на SMS; отказ обоих каналов ведёт в DLQ."""
    main_module.dispatcher.adapters[Channel.PUSH] = PushAdapter(fail_times=5)
    main_module.dispatcher.adapters[Channel.SMS] = SmsAdapter(fail_times=0)
    assert client.post("/api/v1/events", json=_event("order.status_changed")).status_code == 202
    rec = main_module.dispatcher.notifications[0]
    assert rec.status.value == "delivered" and rec.fallback_used is True and rec.channel == Channel.SMS
    assert rec.attempts_count == 6 and len(main_module.dispatcher.dlq) == 0

    # Проверка попадания в DLQ при отказе и основного, и резервного каналов
    main_module.dispatcher.adapters[Channel.PUSH] = PushAdapter(fail_times=5)
    main_module.dispatcher.adapters[Channel.SMS] = SmsAdapter(fail_times=5)
    assert client.post("/api/v1/events", json=_event("bonus.debited")).status_code == 202
    failed = main_module.dispatcher.notifications[1]
    assert failed.status.value == "failed" and failed.attempts_count == 10 and len(main_module.dispatcher.dlq) == 1


def test_pmi_09_hot_template_update(client: TestClient) -> None:
    """ПМИ-09: горячее обновление шаблона Jinja2 применяется без перезапуска."""
    upd = client.put(
        "/api/v1/templates/tpl-bonus-accrued-push",
        json={
            "event_type": "bonus.accrued", "channel": "push", "subject_tpl": "Бонусы",
            "body_tpl": "Зачислено +{{ amount }} б. Баланс: {{ balance }} б.", "updated_by": "admin.rudnikova",
        },
    )
    assert upd.status_code == 200 and upd.json()["version"] == 2
    client.post("/api/v1/events", json=_event(payload={"amount": 250, "balance": 1790}))
    assert main_module.dispatcher.notifications[0].rendered_preview_masked == "Зачислено +250 б. Баланс: 1790 б."


def test_pmi_10_pii_masking_152fz(client: TestClient) -> None:
    """ПМИ-10: маскирование телефона/email/push-токена и отсутствие утечки ПДн в API."""
    assert mask_phone("+7 (911) 234-45-67") == "+7 (9**) ***-45-67"
    assert mask_email("alexey.ivanov@mail.ru") == "a***v@mail.ru"
    assert mask_push_token("fcm_token_77ab88cd9f4a") == "device:**9f4a"

    client.put(
        f"/api/v1/clients/{main_module.DEMO_CLIENT_ID}/preferences",
        json={"event_type": "order.electronic_receipt", "primary_channel": "email", "fallback_channel": "sms", "enabled": True},
    )
    client.post("/api/v1/events", json=_event("order.electronic_receipt", payload={"receipt_number": "R-98412", "total": 1490}))
    raw_json = client.get("/api/v1/notifications", params={"client_id": str(main_module.DEMO_CLIENT_ID)}).text
    assert "a***v@mail.ru" in raw_json and "alexey.ivanov@mail.ru" not in raw_json and "234-45-67" not in raw_json
