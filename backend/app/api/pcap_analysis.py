
from fastapi import APIRouter, Depends, File, HTTPException, UploadFile
from sqlalchemy.orm import Session

from app.db.database import get_db
from app.services.flow_ingestion import ingest_flow_batch
from app.services.pcap_analysis import extract_flows_from_pcap
from app.services.automatic_analysis import run_automatic_analysis


router = APIRouter()

MAX_PCAP_FILE_SIZE = 20 * 1024 * 1024

ALLOWED_EXTENSIONS = {
    ".pcap",
    ".pcapng",
}


@router.post("/upload")
async def upload_pcap_file(
    file: UploadFile = File(...),
    db: Session = Depends(get_db),
):
    """
    Upload a PCAP or PCAPNG file.

    Extract network flows, save them, and automatically
    perform rule-based and ML analysis.
    """

    filename = (file.filename or "").lower()

    if not any(
        filename.endswith(extension)
        for extension in ALLOWED_EXTENSIONS
    ):
        raise HTTPException(
            status_code=400,
            detail="Only .pcap and .pcapng files are supported.",
        )

    try:
        file_content = await file.read(
            MAX_PCAP_FILE_SIZE + 1
        )

        if not file_content:
            raise HTTPException(
                status_code=400,
                detail="The uploaded file is empty.",
            )

        if len(file_content) > MAX_PCAP_FILE_SIZE:
            raise HTTPException(
                status_code=413,
                detail="PCAP file exceeds the 20 MB upload limit.",
            )

        # -------------------------------------------
        # 1. EXTRACT NETWORK FLOWS
        # -------------------------------------------

        extracted_flows = extract_flows_from_pcap(
            file_content
        )

        # -------------------------------------------
        # 2. SAVE EXTRACTED FLOWS
        # -------------------------------------------

        ingestion_result = ingest_flow_batch(
            db,
            extracted_flows,
        )

        flow_ids = [
            record["id"]
            for record in ingestion_result["records"]
        ]

        # -------------------------------------------
        # 3. AUTOMATICALLY ANALYZE IMPORTED FLOWS
        # -------------------------------------------

        automatic_analysis = run_automatic_analysis(
            db,
            flow_ids,
        )

        # -------------------------------------------
        # 4. BUILD UPLOAD SUMMARY
        # -------------------------------------------

        protocol_counts = {}

        for flow in extracted_flows:
            protocol = flow.protocol

            protocol_counts[protocol] = (
                protocol_counts.get(protocol, 0) + 1
            )

        total_packets = sum(
            flow.total_forward_packets
            + flow.total_backward_packets
            for flow in extracted_flows
        )

        return {
            "message": (
                "PCAP file imported and automatically "
                "analyzed successfully."
            ),
            "filename": file.filename,
            "total_flows_extracted": len(extracted_flows),
            "total_flows_ingested": ingestion_result[
                "total_ingested"
            ],
            "total_packets_in_flows": total_packets,
            "protocol_counts": protocol_counts,
            "ingestion": ingestion_result,
            "automatic_analysis": automatic_analysis,
        }

    except HTTPException:
        raise

    except ValueError as error:
        raise HTTPException(
            status_code=400,
            detail=str(error),
        )

    except Exception as error:
        raise HTTPException(
            status_code=500,
            detail=(
                "PCAP processing or automatic analysis failed. "
                f"Details: {str(error)}"
            ),
        )

    finally:
        await file.close()
