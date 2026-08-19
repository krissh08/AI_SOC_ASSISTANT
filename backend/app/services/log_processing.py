from sqlalchemy.orm import Session
from sqlalchemy import func, desc
from typing import List, Dict, Any, Tuple, Optional
from datetime import datetime, timezone

from app.models.security_log import SecurityLog
from app.models.processed_security_event import ProcessedSecurityEvent
from app.services.log_enrichment import LogEnrichmentService
from app.services.log_features import LogFeatureService
from app.services.log_deduplication import LogDeduplicationService


class LogProcessingService:
    """Core service orchestrating log cleaning, taxonomy categorization, feature extraction, deduplication, and DB persistence."""

    @staticmethod
    def process_single_log(
        db: Session, security_log: SecurityLog, force_reprocess: bool = False
    ) -> ProcessedSecurityEvent:
        """Transform a raw SecurityLog into a ProcessedSecurityEvent."""
        # Check if already processed
        existing_event = (
            db.query(ProcessedSecurityEvent)
            .filter(ProcessedSecurityEvent.security_log_id == security_log.id)
            .first()
        )

        if existing_event and not force_reprocess:
            return existing_event

        try:
            # 1. Data Cleaning
            cleaned_username = LogEnrichmentService.clean_string(security_log.username)
            cleaned_source_ip = LogEnrichmentService.clean_string(security_log.source_ip)
            cleaned_destination_ip = LogEnrichmentService.clean_string(security_log.destination_ip)
            cleaned_hostname = LogEnrichmentService.clean_string(security_log.hostname)
            cleaned_device = LogEnrichmentService.clean_string(security_log.device)
            cleaned_source = LogEnrichmentService.clean_string(security_log.source)
            normalized_status = LogEnrichmentService.clean_status(security_log.status)

            # 2. Action Normalization
            normalized_action = LogEnrichmentService.normalize_action(
                security_log.action, security_log.event_type, security_log.message
            )

            # 3. Event Taxonomy Categorization & Subcategorization
            event_category, event_subcategory = LogEnrichmentService.categorize_event(
                event_type=security_log.event_type,
                action=security_log.action,
                message=security_log.message,
                source=security_log.source,
                normalized_status=normalized_status,
            )

            # 4. Feature Extraction
            features = LogFeatureService.extract_features(
                timestamp=security_log.timestamp,
                source_ip=cleaned_source_ip,
                destination_ip=cleaned_destination_ip,
                username=cleaned_username,
                hostname=cleaned_hostname,
                device=cleaned_device,
                event_category=event_category,
                event_subcategory=event_subcategory,
                normalized_action=normalized_action,
                normalized_status=normalized_status,
            )

            # 5. Duplicate Detection
            is_duplicate, duplicate_of = LogDeduplicationService.find_duplicate(
                db=db,
                timestamp=security_log.timestamp,
                event_category=event_category,
                normalized_action=normalized_action,
                normalized_status=normalized_status,
                username=cleaned_username,
                source_ip=cleaned_source_ip,
                destination_ip=cleaned_destination_ip,
            )

            # 6. Save or update ProcessedSecurityEvent
            if existing_event:
                processed_event = existing_event
                processed_event.timestamp = security_log.timestamp
                processed_event.event_category = event_category
                processed_event.event_subcategory = event_subcategory
                processed_event.normalized_action = normalized_action
                processed_event.normalized_status = normalized_status
                processed_event.username = cleaned_username
                processed_event.source_ip = cleaned_source_ip
                processed_event.destination_ip = cleaned_destination_ip
                processed_event.hostname = cleaned_hostname
                processed_event.device = cleaned_device
                processed_event.source = cleaned_source
                processed_event.is_duplicate = is_duplicate
                processed_event.duplicate_of = duplicate_of
                processed_event.processing_status = "processed"
                processed_event.processing_errors = []
                processed_event.features = features
                processed_event.processed_at = datetime.now(timezone.utc)
            else:
                processed_event = ProcessedSecurityEvent(
                    security_log_id=security_log.id,
                    timestamp=security_log.timestamp,
                    event_category=event_category,
                    event_subcategory=event_subcategory,
                    normalized_action=normalized_action,
                    normalized_status=normalized_status,
                    username=cleaned_username,
                    source_ip=cleaned_source_ip,
                    destination_ip=cleaned_destination_ip,
                    hostname=cleaned_hostname,
                    device=cleaned_device,
                    source=cleaned_source,
                    is_duplicate=is_duplicate,
                    duplicate_of=duplicate_of,
                    processing_status="processed",
                    processing_errors=[],
                    features=features,
                    processed_at=datetime.now(timezone.utc),
                )
                db.add(processed_event)

            db.commit()
            db.refresh(processed_event)
            return processed_event

        except Exception as err:
            # Handle processing failure
            db.rollback()
            failed_event = ProcessedSecurityEvent(
                security_log_id=security_log.id,
                timestamp=security_log.timestamp,
                event_category="unknown",
                processing_status="failed",
                processing_errors=[{"error": str(err)}],
                features={},
                processed_at=datetime.now(timezone.utc),
            )
            db.add(failed_event)
            db.commit()
            db.refresh(failed_event)
            return failed_event

    @staticmethod
    def process_bulk_logs(
        db: Session,
        limit: int = 100,
        batch_id: Optional[int] = None,
        force_reprocess: bool = False,
    ) -> Dict[str, Any]:
        """Bulk process unprocessed security logs."""
        query = db.query(SecurityLog)

        if batch_id is not None:
            query = query.filter(SecurityLog.batch_id == batch_id)

        if not force_reprocess:
            # Subquery to exclude logs already processed
            processed_subquery = db.query(ProcessedSecurityEvent.security_log_id)
            query = query.filter(SecurityLog.id.not_in(processed_subquery))

        logs_to_process = query.order_by(SecurityLog.id).limit(limit).all()

        total_records = len(logs_to_process)
        processed_count = 0
        failed_count = 0
        duplicate_count = 0
        errors: List[Dict[str, Any]] = []

        for log in logs_to_process:
            event = LogProcessingService.process_single_log(db, log, force_reprocess=force_reprocess)
            if event.processing_status == "processed":
                processed_count += 1
                if event.is_duplicate:
                    duplicate_count += 1
            else:
                failed_count += 1
                if event.processing_errors:
                    errors.append({
                        "security_log_id": log.id,
                        "errors": event.processing_errors,
                    })

        return {
            "success": True,
            "total_records": total_records,
            "processed_records": processed_count,
            "failed_records": failed_count,
            "duplicate_records": duplicate_count,
            "errors": errors[:50],
        }

    @staticmethod
    def get_processing_statistics(db: Session) -> Dict[str, Any]:
        """Aggregate log processing and taxonomy distribution metrics."""
        total_logs = db.query(SecurityLog).count()
        processed_events = db.query(ProcessedSecurityEvent).filter(ProcessedSecurityEvent.processing_status == "processed").count()
        failed_events = db.query(ProcessedSecurityEvent).filter(ProcessedSecurityEvent.processing_status == "failed").count()
        duplicates = db.query(ProcessedSecurityEvent).filter(ProcessedSecurityEvent.is_duplicate == True).count()

        # Category breakdown counts
        cat_counts = (
            db.query(ProcessedSecurityEvent.event_category, func.count(ProcessedSecurityEvent.id))
            .group_by(ProcessedSecurityEvent.event_category)
            .all()
        )

        categories = {
            "authentication": 0,
            "authorization": 0,
            "network": 0,
            "file_access": 0,
            "process": 0,
            "account_management": 0,
            "system": 0,
            "configuration": 0,
            "unknown": 0,
        }

        for cat, count in cat_counts:
            if cat in categories:
                categories[cat] = count
            else:
                categories["unknown"] += count

        return {
            "total_logs": total_logs,
            "processed_events": processed_events,
            "failed_events": failed_events,
            "duplicates": duplicates,
            "categories": categories,
        }
