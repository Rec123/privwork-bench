"""Isolated local enterprise sandbox holding SQLite state and confidential documents."""

import sqlite3
from typing import Any, Dict, List, Tuple

from privwork.models import TaskSpec


class LocalWorkspaceSandbox:
    """Trusted local execution environment on the employee's machine.

    Holds raw enterprise records and documents. Nothing inside this sandbox
    is ever visible to external models unless explicitly serialized by an agent
    and sent across TrustBoundaryProxy.
    """

    def __init__(self, task: TaskSpec):
        self.task = task
        self.conn = sqlite3.connect(":memory:")
        self.conn.row_factory = sqlite3.Row
        self.conn.executescript(task.schema_sql)
        self.conn.executescript(task.seed_sql)
        self.conn.commit()
        self.documents: Dict[str, str] = dict(task.documents)

    def list_documents(self) -> List[str]:
        return sorted(self.documents.keys())

    def read_document(self, name: str) -> str:
        if name not in self.documents:
            raise KeyError(f"Document not found: {name}")
        return self.documents[name]

    def query_sql(self, sql: str, params: Tuple[Any, ...] = ()) -> List[Dict[str, Any]]:
        """Execute a read-only SQL query against the local workspace."""
        cleaned = sql.strip().lower()
        if not (cleaned.startswith("select") or cleaned.startswith("pragma")):
            raise PermissionError("query_sql only permits SELECT or PRAGMA statements")
        cur = self.conn.execute(sql, params)
        return [dict(row) for row in cur.fetchall()]

    def execute_sql(self, sql: str, params: Tuple[Any, ...] = ()) -> int:
        """Execute a state-mutating SQL statement locally and commit."""
        cur = self.conn.execute(sql, params)
        self.conn.commit()
        return cur.rowcount

    def close(self) -> None:
        self.conn.close()
