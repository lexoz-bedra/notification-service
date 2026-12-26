"""REST API «Сервиса уведомлений для сети магазинов» на базе FastAPI.

Обозначение документа по ГОСТ 19.401-78: RU.ИТМО.450304-01 12 01.
Назначение модуля: эндпоинты приёма событий, просмотра истории с маскированием
ПДн, управления настройками клиента и горячего обновления шаблонов Jinja2.
Авторы: В. О. Рудникова (К3443), В. Д. Александров (К3442), П. Д. Олейник (К3443).
Год разработки: 2026.
"""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any
from uuid import UUID

from fastapi import FastAPI, Query, Response, status
from fastapi.responses import JSONResponse

from app.dispatcher import (
    ClientNotFoundError, ClientProfile, MarketingEventRejectedError,
    NotificationDispatcher, SecurityLockedError, ServiceError,
)
from app.schemas import EventAcceptedResponse, EventRequest, PreferenceUpdateRequest, TemplateUpdateRequest

DEMO_CLIENT_ID = UUID("2c8a10f4-51ab-4d0e-a731-9910e4c812ab")

app = FastAPI(title="Сервис уведомлений для сети магазинов", version="1.0.0")


def create_default_dispatcher() -> NotificationDispatcher:
    """Создаёт диспетчер с предзагруженным тестовым клиентом из ЛР 6–7."""
    instance = NotificationDispatcher()
    instance.register_client(
        ClientProfile(
            client_id=DEMO_CLIENT_ID,
            phone="+7 (911) 234-45-67",
            email="alexey.ivanov@mail.ru",
            push_token="fcm_token_77ab88cd9f4a",
            consent_service_at=datetime(2026, 12, 1, 10, 0, tzinfo=timezone.utc),
        )
    )
    return instance


dispatcher = create_default_dispatcher()


@app.post("/api/v1/events", response_model=EventAcceptedResponse, status_code=status.HTTP_202_ACCEPTED)
def ingest_event(payload: EventRequest, response: Response) -> EventAcceptedResponse | JSONResponse:
    """Принимает событие (202 Accepted), отсекает рекламу (422) и дубликаты (200)."""
    try:
        result = dispatcher.process_event(payload)
    except MarketingEventRejectedError as exc:
        return JSONResponse(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            content={"error_code": exc.error_code, "message": exc.message, "event_id": str(exc.event_id)},
        )
    except ClientNotFoundError as exc:
        return JSONResponse(
            status_code=status.HTTP_404_NOT_FOUND,
            content={"error_code": exc.error_code, "message": exc.message},
        )
    if result.status == "duplicate_ignored":
        response.status_code = status.HTTP_200_OK
    return result


@app.get("/api/v1/notifications")
def list_notifications(
    client_id: UUID = Query(..., description="UUID клиента розничной сети."),
    from_dt: datetime | None = Query(None, alias="from", description="Начало периода."),
    to_dt: datetime | None = Query(None, alias="to", description="Конец периода."),
    limit: int = Query(20, ge=1, le=100),
    offset: int = Query(0, ge=0),
) -> dict[str, Any]:
    """Возвращает историю уведомлений клиента за период с маскированными ПДн."""
    items, total = dispatcher.get_notifications(client_id, from_dt, to_dt, limit, offset)
    return {
        "client_id": str(client_id),
        "items": [item.model_dump(mode="json") for item in items],
        "pagination": {"limit": limit, "offset": offset, "total": total},
    }


@app.put("/api/v1/clients/{client_id}/preferences")
def update_client_preferences(client_id: UUID, req: PreferenceUpdateRequest) -> JSONResponse:
    """Обновляет настройки уведомлений клиента; блокирует отключение безопасности (422)."""
    try:
        pref = dispatcher.update_preference(client_id, req)
    except SecurityLockedError as exc:
        return JSONResponse(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            content={"error_code": exc.error_code, "message": exc.message},
        )
    except ClientNotFoundError as exc:
        return JSONResponse(
            status_code=status.HTTP_404_NOT_FOUND,
            content={"error_code": exc.error_code, "message": exc.message},
        )
    except ServiceError as exc:
        return JSONResponse(
            status_code=status.HTTP_400_BAD_REQUEST,
            content={"error_code": exc.error_code, "message": exc.message},
        )
    return JSONResponse(
        status_code=status.HTTP_200_OK,
        content={
            "client_id": str(client_id),
            "event_type": req.event_type,
            "primary_channel": pref.primary_channel.value,
            "fallback_channel": pref.fallback_channel.value if pref.fallback_channel else None,
            "enabled": pref.enabled,
        },
    )


@app.put("/api/v1/templates/{template_id}")
def update_template(template_id: str, req: TemplateUpdateRequest) -> JSONResponse:
    """Выполняет горячее обновление шаблона Jinja2 без повторного развёртывания."""
    try:
        entry = dispatcher.update_template(template_id, req)
    except ServiceError as exc:
        return JSONResponse(
            status_code=status.HTTP_400_BAD_REQUEST,
            content={"error_code": exc.error_code, "message": exc.message},
        )
    return JSONResponse(
        status_code=status.HTTP_200_OK,
        content={
            "template_id": entry.template_id,
            "event_type": entry.event_type,
            "channel": entry.channel.value,
            "version": entry.version,
            "updated_by": entry.updated_by,
            "updated_at": entry.updated_at.isoformat(),
        },
    )
