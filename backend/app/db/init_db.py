
from app.db.database import Base, engine

# Import models so SQLAlchemy registers their tables.
from app.models.network_flow import NetworkFlow
from app.models.threat import Threat

def init_db():
    Base.metadata.create_all(bind=engine)

if __name__ == "__main__":
    init_db()
    print("Database tables created successfully!")