"""Read-only tenant-scoped PostgreSQL snapshot adapter.

Use a dedicated restricted login, never the existing relay's owner login.
Snapshots must be provisioned by an independently authorized ingestion path.
No migration or record copying is executed by this application.
"""
import re
from urllib.parse import urlsplit
from .vishnu_v1 import Principal,SourceGrant,ROLES,epoch

IDENT=re.compile(r"^[A-Za-z0-9_-]{1,64}$")
def checked_scope(principal,grant,now):
    if (not isinstance(principal,Principal) or not isinstance(grant,SourceGrant)
        or not isinstance(principal.tenant,str) or not IDENT.fullmatch(principal.tenant)
        or not isinstance(principal.actor,str) or not IDENT.fullmatch(principal.actor)
        or principal.role not in ROLES or grant.tenant!=principal.tenant
        or grant.scope!="synthetic_fixture_only" or not epoch(now)
        or not epoch(grant.expires_at) or now>=grant.expires_at):
        raise PermissionError("Invalid source scope")

class PostgresSnapshotSource:
    def __init__(self,dsn,*,connect=None):
        if not isinstance(dsn,str) or urlsplit(dsn).scheme not in ("postgres","postgresql"):
            raise ValueError("Dedicated PostgreSQL URL required")
        if connect is None:
            import psycopg
            connect=psycopg.connect
        self._dsn=dsn
        self._connect=connect
    def __call__(self,principal,grant,now):
        checked_scope(principal,grant,now)
        with self._connect(self._dsn,connect_timeout=5) as conn:
            with conn.cursor() as cur:
                cur.execute("SET TRANSACTION READ ONLY")
                cur.execute("SET LOCAL statement_timeout = '3000ms'")
                cur.execute("""SELECT r.rolsuper, r.rolbypassrls,
                    c.relrowsecurity,c.relforcerowsecurity,
                    pg_has_role(current_user,c.relowner,'MEMBER')
                    FROM pg_roles r JOIN pg_class c ON c.oid='vishnu.source_snapshots'::regclass
                    WHERE r.rolname=current_user""")
                flags=cur.fetchone()
                if flags!=(False,False,True,True,False):
                    raise PermissionError("Restricted RLS database role required")
                cur.execute("SELECT set_config('vishnu.tenant',%s,true)",(principal.tenant,))
                cur.execute("""SELECT feed_json FROM vishnu.source_snapshots
                    WHERE tenant=%s AND scope=%s AND observed_at<=%s
                    AND observed_at>%s
                    ORDER BY observed_at DESC, snapshot_id DESC LIMIT 1""",
                    (principal.tenant,grant.scope,now,now-60))
                row=cur.fetchone()
        if row is None:return {}
        if not isinstance(row[0],dict):raise ValueError("Invalid feed snapshot")
        return row[0]
