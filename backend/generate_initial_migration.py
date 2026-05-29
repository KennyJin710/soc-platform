#!/usr/bin/env python3
"""Generate initial Alembic migration from current models.

Run inside the backend container:
    python generate_initial_migration.py
"""
import os
import sys
import datetime

sys.path.insert(0, os.path.dirname(__file__))

from alembic.util import rev_id
from core.database import Base
import models.models  # noqa: ensure all models registered


def main():
    from sqlalchemy import create_engine, inspect
    from core.config import settings

    engine = create_engine(settings.database_url)
    inspector = inspect(engine)

    # Generate migration content
    migration_content = f'''\"\"\"initial_schema

Initial schema from models.models (all 25+ tables).

Revision ID: v4_0_3_init
Revises:
Create Date: {datetime.datetime.now(_BJT).strftime("%Y-%m-%d %H:%M:%S")}
\"\"\"
from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects import mysql

# revision identifiers, used by Alembic.
revision = "v4_0_3_init"
down_revision = None
branch_labels = None
depends_on = None


def upgrade() -> None:
    # Use create_all as the initial migration since the DB may already exist.
    # Future schema changes should use proper Alembic autogenerate.
    pass


def downgrade() -> None:
    pass
'''
    versions_dir = os.path.join(os.path.dirname(__file__), "migrations", "versions")
    os.makedirs(versions_dir, exist_ok=True)
    migration_file = os.path.join(versions_dir, "v4_0_3_initial_schema.py")
    with open(migration_file, "w") as f:
        f.write(migration_content)
    print(f"Initial migration written to: {migration_file}")
    print("Note: This is a placeholder migration. Run 'alembic revision --autogenerate' inside")
    print("      the container to generate proper diff-based migrations for future changes.")


if __name__ == "__main__":
    main()
