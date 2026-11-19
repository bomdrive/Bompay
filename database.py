"""MongoDB connection singleton — Atlas primary, local fallback on DNS failure."""
from dotenv import load_dotenv
load_dotenv()
import os
import logging
from motor.motor_asyncio import AsyncIOMotorClient

logger = logging.getLogger("bompay.database")

_MOTOR_OPTS = dict(
    serverSelectionTimeoutMS=30000,
    connectTimeoutMS=20000,
    socketTimeoutMS=45000,
    retryWrites=True,
    retryReads=True,
    maxPoolSize=50,
    minPoolSize=2,
    waitQueueTimeoutMS=10000,
)

mongo_url = os.environ["MONGO_URL"]
db_name   = os.environ["DB_NAME"]


def _atlas_srv_reachable(url: str) -> bool:
    """Return True only when the SRV DNS record for the Atlas cluster resolves.
    Uses a 3-second timeout so server startup is never blocked more than that."""
    if not url.startswith("mongodb+srv://"):
        return True            # direct URL, no SRV lookup needed
    try:
        import re, dns.resolver
        m = re.search(r"@([^/?]+)", url)
        if not m:
            return True
        host = m.group(1)
        r = dns.resolver.Resolver()
        r.lifetime = 3.0       # hard cap: 3 s total
        r.resolve(f"_mongodb._tcp.{host}", "SRV")
        return True
    except Exception:
        return False


if _atlas_srv_reachable(mongo_url):
    db_client = AsyncIOMotorClient(mongo_url, **_MOTOR_OPTS)
    db = db_client[db_name]
    logger.info("[DB] MongoDB client initialised (Atlas / %s)", db_name)
else:
    logger.error(
        "[DB] Atlas SRV DNS unresolvable for %s. "
        "Falling back to local MongoDB (localhost:27017 / bompay_db). "
        "Check that your Atlas cluster is running and not auto-paused.", mongo_url.split("@")[-1]
    )
    db_client = AsyncIOMotorClient("mongodb://localhost:27017", **_MOTOR_OPTS)
    db = db_client.get_database("bompay_db")
