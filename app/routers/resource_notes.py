from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field

from ..db import get_conn
from ..dependencies import get_current_user
from ..repositories import ResourceRepository
from ..services import AccessService, PERM_VIEW, PERM_WRITE

router = APIRouter(prefix="/resources", tags=["resource notes"])
access = AccessService()


class Note(BaseModel):
    note: str = Field(max_length=500)


def check_access(user, resource_id, permission):
    access.assert_permission(user, permission, resource_id)
    if not ResourceRepository().get_by_id(resource_id):
        raise HTTPException(status_code=404, detail="Resource not found")


@router.get("/{resource_id}/note", response_model=Note)
def get_note(resource_id: int, user: dict = Depends(get_current_user)):
    check_access(user, resource_id, PERM_VIEW)
    with get_conn() as conn:
        row = conn.execute("SELECT note FROM resource_notes WHERE resource_id = ?", (resource_id,)).fetchone()
    return Note(note=row["note"] if row else "")


@router.put("/{resource_id}/note", response_model=Note)
def save_note(resource_id: int, payload: Note, user: dict = Depends(get_current_user)):
    check_access(user, resource_id, PERM_WRITE)
    with get_conn() as conn, conn:
        conn.execute(
            "INSERT INTO resource_notes (resource_id, note) VALUES (?, ?) "
            "ON CONFLICT(resource_id) DO UPDATE SET note = excluded.note",
            (resource_id, payload.note),
        )
    return payload
