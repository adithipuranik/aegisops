from app.db.database import Base, engine

# Import models here when we create them.
# This ensures SQLAlchemy registers them with Base.


def init_db():
    Base.metadata.create_all(bind=engine)


if __name__ == "__main__":
    init_db()
    print("Database tables initialized successfully.")