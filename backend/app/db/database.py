from sqlalchemy import create_engine
from sqlalchemy.orm import declarative_base, sessionmaker

# Temporary database URL
# We will configure PostgreSQL later.
DATABASE_URL = "sqlite:///./aegisops.db"

# Create database engine
engine = create_engine(
    DATABASE_URL,
    connect_args={"check_same_thread": False},
)

# Create database sessions
SessionLocal = sessionmaker(
    autocommit=False,
    autoflush=False,
    bind=engine,
)

# Base class for database models
Base = declarative_base()


# Database session dependency
def get_db():
    db = SessionLocal()

    try:
        yield db
    finally:
        db.close()