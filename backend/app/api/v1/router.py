from fastapi import APIRouter
from backend.app.api.v1.routes.analyses import router as analyses_router
from backend.app.api.v1.routes.benchmarks import router as benchmarks_router
from backend.app.api.v1.routes.system import router as system_router
from backend.app.api.v1.routes.references import router as references_router
from backend.app.api.v1.routes.jobs import router as jobs_router
from backend.app.api.v1.routes.auth import router as auth_router
from backend.app.api.v1.routes.adversary import router as adversary_router
from backend.app.api.v1.routes.datasets import router as datasets_router

api_router = APIRouter()
api_router.include_router(system_router, tags=["system"])
api_router.include_router(auth_router, tags=["auth"])
api_router.include_router(analyses_router, tags=["analyses"])
api_router.include_router(benchmarks_router, tags=["benchmarks"])
api_router.include_router(references_router, tags=["references"])
api_router.include_router(jobs_router, tags=["jobs"])
api_router.include_router(adversary_router, tags=["adversary"])
api_router.include_router(datasets_router, tags=["datasets"])
