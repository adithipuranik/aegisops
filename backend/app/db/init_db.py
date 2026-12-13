from sqlalchemy import inspect, text

from app.db.database import Base, engine
from app.models.network_flow import NetworkFlow
from app.models.threat import Threat


def init_db():
    # Create tables that do not already exist
    Base.metadata.create_all(bind=engine)

    # Check whether the threats table exists
    inspector = inspect(engine)

    if "threats" in inspector.get_table_names():
        columns = [
            column["name"]
            for column in inspector.get_columns("threats")
        ]

        # Add risk_score column to existing database if missing
        if "risk_score" not in columns:
            with engine.begin() as connection:
                connection.execute(
                    text(
                        "ALTER TABLE threats "
                        "ADD COLUMN risk_score INTEGER NOT NULL DEFAULT 0"
                    )
                )

            print("Added risk_score column to threats table.")


if __name__ == "__main__":
    init_db()
    print("Database tables created successfully!")