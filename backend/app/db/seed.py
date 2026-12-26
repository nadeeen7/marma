"""Idempotent seed script creating one demo project and one demo target.

Run from the backend directory:
    python -m app.db.seed
"""

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.db.models import Project, SpecSource, Target
from app.db.session import SessionLocal

DEMO_PROJECT_NAME = "Demo API Project"
DEMO_PROJECT_DESCRIPTION = "Sample workspace for local authorized API security testing with Marma."
DEMO_TARGET_NAME = "Demo Local API"
DEMO_TARGET_BASE_URL = "http://localhost:8080"
DEMO_TARGET_ALLOWED_HOSTS = ["localhost", "127.0.0.1"]


def seed_demo_data(db: Session) -> tuple[Project, Target, bool]:
    """Create the demo project and target if they do not already exist.

    Returns (project, target, created_any).
    """
    created_any = False

    project = db.scalar(select(Project).where(Project.name == DEMO_PROJECT_NAME))
    if project is None:
        project = Project(
            name=DEMO_PROJECT_NAME,
            description=DEMO_PROJECT_DESCRIPTION,
        )
        db.add(project)
        db.flush()
        created_any = True

    target = db.scalar(
        select(Target).where(
            Target.project_id == project.id,
            Target.name == DEMO_TARGET_NAME,
        )
    )
    if target is None:
        target = Target(
            project_id=project.id,
            name=DEMO_TARGET_NAME,
            base_url=DEMO_TARGET_BASE_URL,
            spec_source=SpecSource.NONE,
            spec_raw=None,
            authorized_confirmed=False,
            authorized_at=None,
            allowed_hosts=list(DEMO_TARGET_ALLOWED_HOSTS),
        )
        db.add(target)
        created_any = True

    db.commit()
    db.refresh(project)
    db.refresh(target)
    return project, target, created_any


def main() -> None:
    with SessionLocal() as db:
        project, target, created_any = seed_demo_data(db)
        action = "Seeded" if created_any else "Already present"
        print(f"{action}: project='{project.name}' ({project.id})")
        print(f"{action}: target='{target.name}' ({target.id}) -> {target.base_url}")


if __name__ == "__main__":
    main()
