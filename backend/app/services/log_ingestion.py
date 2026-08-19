from sqlalchemy.orm import Session
from typing import List, Dict, Any, Tuple, Optional
from datetime import datetime, timezone
import json

from app.models.security_log import SecurityLog
from app.models.ingestion_batch import IngestionBatch
from app.schemas.security_log import SecurityLogCreate
from app.services.log_normalizer import LogNormalizer
from app.services.log_parser import LogParser


class LogIngestionService:
    """Core service for log normalization, validation, batch tracking, and database persistence."""

    @staticmethod
    def ingest_single(
        db: Session, log_input: Dict[str, Any], batch_id: Optional[int] = None
    ) -> SecurityLog:
        """Process, normalize, validate, and store a single log dictionary."""
        normalized = LogNormalizer.normalize_dict(log_input)

        # Validate with Pydantic schema
        schema_obj = SecurityLogCreate(**normalized)

        # Map to SQLAlchemy SecurityLog ORM model
        db_log = SecurityLog(
            timestamp=schema_obj.timestamp or datetime.now(timezone.utc),
            source=schema_obj.source,
            event_type=schema_obj.event_type,
            username=schema_obj.username,
            source_ip=schema_obj.source_ip,
            destination_ip=schema_obj.destination_ip,
            hostname=schema_obj.hostname,
            device=schema_obj.device,
            action=schema_obj.action,
            status=schema_obj.status,
            message=schema_obj.message,
            raw_log=schema_obj.raw_log or json.dumps(log_input),
            log_metadata=schema_obj.metadata,
            batch_id=batch_id,
        )

        db.add(db_log)
        db.commit()
        db.refresh(db_log)
        return db_log

    @staticmethod
    def ingest_bulk(
        db: Session, logs_raw: List[Dict[str, Any]], batch_id: Optional[int] = None
    ) -> Tuple[List[SecurityLog], List[Dict[str, Any]]]:
        """Process and persist a list of raw log dicts. Returns (valid_logs, errors)."""
        valid_orm_logs: List[SecurityLog] = []
        errors: List[Dict[str, Any]] = []

        for idx, raw_item in enumerate(logs_raw):
            try:
                if not isinstance(raw_item, dict):
                    errors.append({
                        "index": idx,
                        "error": "Log record must be a JSON object dictionary.",
                        "raw": str(raw_item),
                    })
                    continue

                normalized = LogNormalizer.normalize_dict(raw_item)
                schema_obj = SecurityLogCreate(**normalized)

                db_log = SecurityLog(
                    timestamp=schema_obj.timestamp or datetime.now(timezone.utc),
                    source=schema_obj.source,
                    event_type=schema_obj.event_type,
                    username=schema_obj.username,
                    source_ip=schema_obj.source_ip,
                    destination_ip=schema_obj.destination_ip,
                    hostname=schema_obj.hostname,
                    device=schema_obj.device,
                    action=schema_obj.action,
                    status=schema_obj.status,
                    message=schema_obj.message,
                    raw_log=schema_obj.raw_log or json.dumps(raw_item),
                    log_metadata=schema_obj.metadata,
                    batch_id=batch_id,
                )
                valid_orm_logs.append(db_log)
            except Exception as err:
                errors.append({
                    "index": idx,
                    "error": str(err),
                    "raw": str(raw_item)[:200],
                })

        if valid_orm_logs:
            db.add_all(valid_orm_logs)
            db.commit()
            for log in valid_orm_logs:
                db.refresh(log)

        return valid_orm_logs, errors

    @staticmethod
    def ingest_file(
        db: Session, filename: str, content: str, file_format: str
    ) -> IngestionBatch:
        """Parse uploaded file content, normalize records, track ingestion batch, and persist logs."""
        # 1. Create IngestionBatch tracking record
        batch = IngestionBatch(
            filename=filename,
            source_type="file_upload",
            file_format=file_format,
            total_records=0,
            successful_records=0,
            failed_records=0,
            status="processing",
            error_summary=[],
        )
        db.add(batch)
        db.commit()
        db.refresh(batch)

        try:
            # 2. Parse file content into list of dictionaries
            if file_format == "json":
                parsed_records = LogParser.parse_json(content)
            elif file_format == "csv":
                parsed_records = LogParser.parse_csv(content)
            elif file_format in {"txt", "log"}:
                parsed_records = LogParser.parse_text(content)
            else:
                raise ValueError(f"Unsupported file format: '{file_format}'")

            total_count = len(parsed_records)
            batch.total_records = total_count

            # 3. Process bulk records
            valid_logs, errors = LogIngestionService.ingest_bulk(db, parsed_records, batch_id=batch.id)

            # 4. Update batch metrics and status
            batch.successful_records = len(valid_logs)
            batch.failed_records = len(errors)
            batch.error_summary = errors[:100]  # Store up to 100 error details

            if batch.failed_records == 0 and batch.successful_records > 0:
                batch.status = "completed"
            elif batch.successful_records > 0 and batch.failed_records > 0:
                batch.status = "completed_with_errors"
            elif batch.successful_records == 0 and batch.total_records > 0:
                batch.status = "failed"
            else:
                batch.status = "completed"

            db.commit()
            db.refresh(batch)
            return batch

        except Exception as err:
            batch.status = "failed"
            batch.error_summary = [{"error": str(err)}]
            db.commit()
            db.refresh(batch)
            raise err
