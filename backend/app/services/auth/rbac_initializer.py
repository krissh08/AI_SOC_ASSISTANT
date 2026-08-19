from sqlalchemy.orm import Session
from app.models.role import Role, Permission, role_permissions

# Explicit permission registry
ALL_PERMISSIONS = [
    ("dashboard.read", "Read dashboard metrics and trends"),
    ("logs.read", "View security logs"),
    ("logs.ingest", "Ingest and upload security logs"),
    ("processing.read", "View processed security events"),
    ("processing.execute", "Execute log processing pipeline"),
    ("alerts.read", "View rule threat detection alerts"),
    ("alerts.manage", "Acknowledge and update alert statuses"),
    ("incidents.read", "View security incidents and cases"),
    ("incidents.investigate", "Record investigation notes and evidence"),
    ("incidents.update", "Update incident status, priority, and assignment"),
    ("cases.read", "View investigation case files"),
    ("cases.update", "Create and update investigation cases"),
    ("threat_intel.read", "View threat indicators and lookup results"),
    ("threat_intel.manage", "Enrich incidents and manage threat intelligence sources"),
    ("knowledge.read", "View security knowledge documents and chunks"),
    ("knowledge.manage", "Upload and delete knowledge base documents"),
    ("llm.analyze", "Generate AI security analysis"),
    ("rag.search", "Search vector knowledge base"),
    ("rag.analyze", "Generate RAG-augmented security analysis"),
    ("response.read", "View SOAR response plans and audit logs"),
    ("response.recommend", "Request AI response recommendations and author plans"),
    ("response.approve", "Approve or reject SOAR response plans"),
    ("response.execute", "Execute approved SOAR response action items"),
    ("reports.read", "View security reports and historical snapshots"),
    ("reports.create", "Generate live reports and freeze report snapshots"),
    ("users.read", "View platform user accounts"),
    ("users.manage", "Modify user roles, activate or deactivate accounts"),
    ("roles.read", "View roles and permission matrices"),
    ("roles.manage", "Manage system roles and permissions"),
    ("system.manage", "Manage system settings and configurations"),
    ("threat_hunting.read", "Access threat hunting console and view results"),
    ("threat_hunting.execute", "Execute threat hunting queries and entity pivots"),
    ("threat_hunting.save", "Save and manage threat hunting queries"),
    ("threat_hunting.export", "Export threat hunting search results to CSV/JSON"),
    ("analytics.read", "Access SOC operational analytics dashboard"),
    ("analytics.export", "Export SOC analytics metrics and charts"),
    ("executive.read", "Access executive security overview dashboard"),
    ("executive.export", "Export executive PDF and JSON reports"),
    ("executive.ai_summary", "Generate AI executive briefing summaries"),
    ("ai_intelligence.read", "View AI security intelligence analyses and summaries"),
    ("ai_intelligence.analyze", "Request AI alert triage, incident intelligence, narratives, and recommendations"),
    ("ai_intelligence.feedback", "Submit ratings and feedback on AI analysis outputs"),
    ("ai_intelligence.history", "Access complete historical AI analysis records and audit logs"),
]

ROLE_PERMISSIONS_MATRIX = {
    "viewer": [
        "dashboard.read", "incidents.read", "alerts.read", "cases.read",
        "threat_intel.read", "knowledge.read", "reports.read", "logs.read", "processing.read",
        "response.read", "analytics.read",
    ],
    "analyst": [
        "dashboard.read", "incidents.read", "alerts.read", "cases.read",
        "threat_intel.read", "knowledge.read", "reports.read", "logs.read", "processing.read",
        "logs.ingest", "processing.execute", "incidents.investigate", "incidents.update",
        "cases.update", "llm.analyze", "rag.search", "rag.analyze", "response.read",
        "response.recommend", "reports.create", "alerts.manage",
        "threat_hunting.read", "threat_hunting.execute", "threat_hunting.save",
        "analytics.read", "analytics.export",
        "ai_intelligence.read", "ai_intelligence.analyze", "ai_intelligence.feedback",
    ],
    "senior_analyst": [
        "dashboard.read", "incidents.read", "alerts.read", "cases.read",
        "threat_intel.read", "knowledge.read", "reports.read", "logs.read", "processing.read",
        "logs.ingest", "processing.execute", "incidents.investigate", "incidents.update",
        "cases.update", "llm.analyze", "rag.search", "rag.analyze", "response.read",
        "response.recommend", "reports.create", "alerts.manage",
        "response.approve", "response.execute", "threat_intel.manage", "knowledge.manage",
        "threat_hunting.read", "threat_hunting.execute", "threat_hunting.save", "threat_hunting.export",
        "analytics.read", "analytics.export", "executive.read", "executive.export", "executive.ai_summary",
        "ai_intelligence.read", "ai_intelligence.analyze", "ai_intelligence.feedback", "ai_intelligence.history",
    ],
    "admin": [p[0] for p in ALL_PERMISSIONS],  # Admin gets all permissions
}


def seed_rbac_permissions(db: Session):
    """Seed initial permissions, roles, and role-permission mappings into DB if missing."""
    # 1. Seed Permissions
    permission_map = {}
    for name, desc in ALL_PERMISSIONS:
        perm = db.query(Permission).filter(Permission.name == name).first()
        if not perm:
            perm = Permission(name=name, description=desc)
            db.add(perm)
            db.flush()
        permission_map[name] = perm

    # 2. Seed Roles & Mappings
    for role_name, perm_list in ROLE_PERMISSIONS_MATRIX.items():
        role = db.query(Role).filter(Role.name == role_name).first()
        if not role:
            role = Role(name=role_name, description=f"Default {role_name.replace('_', ' ')} role")
            db.add(role)
            db.flush()

        # Update role permissions
        target_perms = [permission_map[pname] for pname in perm_list if pname in permission_map]
        role.permissions = target_perms

    db.commit()
