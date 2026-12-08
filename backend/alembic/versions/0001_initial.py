"""Create initial PhishGuard application tables."""
from alembic import op

from backend.db import Base
from backend import models  # noqa: F401

revision = "0001_initial"
down_revision = None
branch_labels = None
depends_on = None


def upgrade() -> None:
    Base.metadata.create_all(bind=op.get_bind())


def downgrade() -> None:
    # Drop only tables owned by this initial schema, in foreign-key order.
    for table in reversed(Base.metadata.sorted_tables):
        table.drop(bind=op.get_bind(), checkfirst=True)
