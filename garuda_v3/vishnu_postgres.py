"""Read-only tenant-bound PostgreSQL snapshot adapter.

Each tenant uses a distinct restricted login. Never use the existing relay's
owner credentials. The app does not execute migrations or ingest records.
"""
import hashlib
import re
from types import MappingProxyType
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

def tenant_role(tenant):
    if not isinstance(tenant,str) or not IDENT.fullmatch(tenant):raise ValueError("Invalid tenant")
    return "vishnu_r_"+hashlib.sha256(tenant.encode("ascii")).hexdigest()[:48]

class PostgresSnapshotSource:
    def __init__(self,dsns,*,connect=None):
        if not isinstance(dsns,dict) or not 1<=len(dsns)<=32:
            raise ValueError("Explicit tenant-to-restricted-DSN map required")
        for tenant,dsn in dsns.items():
            role=tenant_role(tenant)
            if not isinstance(dsn,str):raise ValueError("Dedicated PostgreSQL URL required")
            u=urlsplit(dsn)
            if u.scheme not in ("postgres","postgresql") or u.username!=role or not u.hostname:
                raise ValueError("Dedicated tenant-bound PostgreSQL login required")
        if len(set(dsns.values()))!=len(dsns):raise ValueError("Shared login prohibited")
        if connect is None:
            import psycopg
            connect=psycopg.connect
        self._dsns=MappingProxyType(dict(dsns))
        self._connect=connect
    def __call__(self,principal,grant,now):
        checked_scope(principal,grant,now)
        dsn=self._dsns.get(principal.tenant)
        if dsn is None:raise PermissionError("No authorized tenant database login")
        with self._connect(dsn,connect_timeout=5) as conn:
            with conn.cursor() as cur:
                cur.execute("SET TRANSACTION READ ONLY")
                cur.execute("SET LOCAL statement_timeout = '3000ms'")
                cur.execute("""SELECT r.rolsuper,r.rolbypassrls,r.rolcreaterole,
                    c.relrowsecurity,c.relforcerowsecurity,
                    pg_has_role(current_user,c.relowner,'MEMBER'),
                    session_user::text,current_user::text
                    FROM pg_roles r JOIN pg_class c ON c.oid='vishnu.source_snapshots'::regclass
                    WHERE r.rolname=current_user""")
                role=tenant_role(principal.tenant)
                if cur.fetchone()!=(False,False,False,True,True,False,role,role):
                    raise PermissionError("Restricted tenant-bound RLS database role required")
                cur.execute("""SELECT feed_json FROM vishnu.source_snapshots
                    WHERE tenant=%s AND scope=%s AND observed_at<=%s
                    AND observed_at>%s
                    ORDER BY observed_at DESC, snapshot_id DESC LIMIT 1""",
                    (principal.tenant,grant.scope,now,now-60))
                row=cur.fetchone()
        if row is None:return {}
        if not isinstance(row[0],dict):raise ValueError("Invalid feed snapshot")
        return row[0]
