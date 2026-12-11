
import csv
import io
from datetime import datetime, timezone
from ipaddress import ip_address

from fastapi import (
    APIRouter,
    Depends,
    File,
    HTTPException,
    Query,
    UploadFile,
)
from sqlalchemy import func
from sqlalchemy.orm import Session

from app.db.database import get_db
from app.models.network_flow import NetworkFlow
from app.schemas.network_flow import (
    NetworkFlowCreate,
    NetworkFlowResponse,
)

router = APIRouter()


# --------------------------------------------------
# CREATE NETWORK FLOW
# --------------------------------------------------

@router.post(
    "/",
    response_model=NetworkFlowResponse,
    status_code=201,
)
def create_network_flow(
    flow_data: NetworkFlowCreate,
    db: Session = Depends(get_db),
):
    new_flow = NetworkFlow(**flow_data.model_dump())

    db.add(new_flow)
    db.commit()
    db.refresh(new_flow)

    return new_flow


# --------------------------------------------------
# BULK IMPORT NETWORK FLOWS FROM CSV
# --------------------------------------------------

@router.post("/bulk-upload")
def bulk_upload_network_flows(
    file: UploadFile = File(...),
    db: Session = Depends(get_db),
):
    # Validate file extension
    if not file.filename or not file.filename.lower().endswith(".csv"):
        raise HTTPException(
            status_code=400,
            detail="Only CSV files are supported",
        )

    # Read uploaded file
    file_content = file.file.read()

    # Limit upload size to 10 MB
    if len(file_content) > 10 * 1024 * 1024:
        raise HTTPException(
            status_code=413,
            detail="CSV file must be smaller than 10 MB",
        )

    try:
        decoded_content = file_content.decode("utf-8-sig")
    except UnicodeDecodeError:
        raise HTTPException(
            status_code=400,
            detail="CSV file must use UTF-8 encoding",
        )

    csv_file = io.StringIO(decoded_content)

    reader = csv.DictReader(csv_file)

    if not reader.fieldnames:
        raise HTTPException(
            status_code=400,
            detail="CSV file is empty or has no header",
        )

    # Normalize header names
    reader.fieldnames = [
        header.strip().lower()
        for header in reader.fieldnames
        if header is not None
    ]

    required_columns = {
        "source_ip",
        "destination_ip",
        "protocol",
    }

    available_columns = set(reader.fieldnames)

    missing_columns = required_columns - available_columns

    if missing_columns:
        raise HTTPException(
            status_code=400,
            detail={
                "message": "CSV is missing required columns",
                "missing_columns": sorted(missing_columns),
            },
        )

    imported_flows = []
    errors = []
    total_rows = 0

    for row_number, raw_row in enumerate(reader, start=2):
        total_rows += 1

        # Normalize row values
        row = {
            key.strip().lower(): (
                value.strip() if value is not None else ""
            )
            for key, value in raw_row.items()
            if key is not None
        }

        # Skip completely empty rows
        if not any(row.values()):
            continue

        try:
            # Validate using the existing Pydantic schema
            flow_data = NetworkFlowCreate.model_validate(row)

            flow_values = flow_data.model_dump()

            # Optional timestamp support
            timestamp_value = row.get("timestamp")

            if timestamp_value:
                try:
                    parsed_timestamp = datetime.fromisoformat(
                        timestamp_value.replace("Z", "+00:00")
                    )

                    if parsed_timestamp.tzinfo is None:
                        parsed_timestamp = parsed_timestamp.replace(
                            tzinfo=timezone.utc
                        )

                except ValueError:
                    raise ValueError(
                        "Invalid timestamp format. Use ISO 8601."
                    )

                flow_values["timestamp"] = parsed_timestamp

            # Create database model
            new_flow = NetworkFlow(**flow_values)

            imported_flows.append(new_flow)

        except Exception as error:
            errors.append(
                {
                    "row": row_number,
                    "error": str(error),
                }
            )

    # Save all valid rows in one transaction
    if imported_flows:
        try:
            db.add_all(imported_flows)
            db.commit()

        except Exception:
            db.rollback()

            raise HTTPException(
                status_code=500,
                detail="Database error while importing CSV records",
            )

    return {
        "message": "CSV import completed",
        "total_rows": total_rows,
        "imported_count": len(imported_flows),
        "rejected_count": len(errors),
        "errors": errors,
    }


# --------------------------------------------------
# GET NETWORK FLOWS WITH FILTERING AND PAGINATION
# --------------------------------------------------

@router.get(
    "/",
    response_model=list[NetworkFlowResponse],
)
def get_network_flows(
    protocol: str | None = Query(
        default=None,
        min_length=1,
        max_length=20,
    ),
    source_ip: str | None = Query(
        default=None,
        min_length=1,
        max_length=45,
    ),
    destination_ip: str | None = Query(
        default=None,
        min_length=1,
        max_length=45,
    ),
    skip: int = Query(
        default=0,
        ge=0,
    ),
    limit: int = Query(
        default=100,
        ge=1,
        le=500,
    ),
    db: Session = Depends(get_db),
):
    query = db.query(NetworkFlow)

    # Filter by protocol
    if protocol is not None:
        protocol = protocol.strip().upper()

        query = query.filter(
            NetworkFlow.protocol == protocol
        )

    # Filter by source IP
    if source_ip is not None:
        try:
            source_ip = str(ip_address(source_ip))
        except ValueError:
            raise HTTPException(
                status_code=422,
                detail="Invalid source IP address",
            )

        query = query.filter(
            NetworkFlow.source_ip == source_ip
        )

    # Filter by destination IP
    if destination_ip is not None:
        try:
            destination_ip = str(ip_address(destination_ip))
        except ValueError:
            raise HTTPException(
                status_code=422,
                detail="Invalid destination IP address",
            )

        query = query.filter(
            NetworkFlow.destination_ip == destination_ip
        )

    # Sort newest records first
    query = query.order_by(
        NetworkFlow.timestamp.desc()
    )

    # Apply pagination
    flows = query.offset(skip).limit(limit).all()

    return flows


# --------------------------------------------------
# GET NETWORK FLOW STATISTICS
# --------------------------------------------------

@router.get("/stats")
def get_network_flow_stats(
    db: Session = Depends(get_db),
):
    total_flows = (
        db.query(func.count(NetworkFlow.id)).scalar()
        or 0
    )

    unique_source_ips = (
        db.query(
            func.count(
                func.distinct(NetworkFlow.source_ip)
            )
        ).scalar()
        or 0
    )

    unique_destination_ips = (
        db.query(
            func.count(
                func.distinct(NetworkFlow.destination_ip)
            )
        ).scalar()
        or 0
    )

    total_bytes = (
        db.query(
            func.sum(NetworkFlow.total_forward_bytes)
            + func.sum(NetworkFlow.total_backward_bytes)
        ).scalar()
        or 0
    )

    average_duration = (
        db.query(
            func.avg(NetworkFlow.flow_duration)
        ).scalar()
        or 0.0
    )

    protocol_results = (
        db.query(
            NetworkFlow.protocol,
            func.count(NetworkFlow.id),
        )
        .group_by(NetworkFlow.protocol)
        .all()
    )

    protocol_counts = {
        protocol: count
        for protocol, count in protocol_results
    }

    return {
        "total_flows": total_flows,
        "unique_source_ips": unique_source_ips,
        "unique_destination_ips": unique_destination_ips,
        "total_bytes": total_bytes,
        "average_flow_duration": round(
            average_duration,
            2,
        ),
        "protocol_counts": protocol_counts,
    }


# --------------------------------------------------
# GET NETWORK FLOW BY ID
# --------------------------------------------------

@router.get(
    "/{flow_id}",
    response_model=NetworkFlowResponse,
)
def get_network_flow(
    flow_id: int,
    db: Session = Depends(get_db),
):
    flow = (
        db.query(NetworkFlow)
        .filter(NetworkFlow.id == flow_id)
        .first()
    )

    if flow is None:
        raise HTTPException(
            status_code=404,
            detail="Network flow not found",
        )

    return flow
