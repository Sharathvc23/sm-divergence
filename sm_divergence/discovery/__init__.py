"""sm-divergence discovery layer — the registry-integrity instantiation.

Supplies the discovery view type (``RecordView``) and the format resolvers
(``KnownSubjectResolver`` for any registry implementing the registry-assisted
resolution profile for known subjects — the DAWN-aligned ``POST /resolve``
binding; ``HttpByIdResolver`` for NEST-style by-id registries;
``NandaIndexV2Resolver`` for the legacy NANDA Index two-hop resolve;
``AnsV2Resolver`` for the Agent Name Service one-hop resolve;
``AnsLogResolver`` for its public transparency-log badge;
``CatalogResolver`` for a published AI Catalog document;
``DnsSvcbResolver`` / ``DnsTxtResolver`` for a DNS zone as a source), all built
on the source-agnostic core. Each resolver
is a thin adapter; adding another registry format is another file here, with no
change to the core diff.
"""

from .ans_log import OUTCOME_NO_BADGE, AnsLogResolver, split_badge_url
from .ans_v2 import AnsV2Resolver, ans_agent_adapter, identity_ansname
from .attestation import SignedRecordCheck, signed_record_adapter, verified_did, verify_signed_record
from .catalog import (
    CATALOG_MEDIA_TYPE,
    OUTCOME_AMBIGUOUS_ENTRY,
    OUTCOME_NESTED_NOT_READ,
    OUTCOME_NO_CATALOG,
    OUTCOME_REDIRECTED,
    WELL_KNOWN_CATALOG_PATH,
    AmbiguousEntry,
    CatalogResolver,
    a2a_interface_url,
    air_identifier,
    entry_to_view,
    identity_identifier,
    latest_entries,
)
from .client import DEFAULT_PATH, RecordAdapter, default_adapter, fetch_view, looks_absent
from .closure import binds_by_did
from .dns_records import (
    DEFAULT_KEY_MAP,
    OUTCOME_AMBIGUOUS_RRSET,
    DnsAnswer,
    DnspythonQuery,
    DnsQuery,
    DnsSvcbResolver,
    DnsTxtResolver,
    DnsZoneResolver,
    DohQuery,
    SvcbRow,
    SvcParamKeyMap,
    identity_owner,
    normalize_owner,
    reduce_ans_txt,
    reduce_svcb_rows,
    svcb_rows_from_text,
    txt_rows_from_text,
)
from .http_by_id import HttpByIdResolver
from .index_v2 import NandaIndexV2Resolver, identity_locator
from .known_subject import (
    DEFAULT_RESOLVE_PATH as KNOWN_SUBJECT_RESOLVE_PATH,
)
from .known_subject import (
    OUTCOME_EXPIRED,
    OUTCOME_REVOKED,
    RESOLUTION_PROFILE,
    RESOLUTION_PROFILES,
    KnownSubjectResolver,
    SubjectFn,
    agent_name_subject,
    target_to_view,
)
from .log_receipt import (
    ReceiptError,
    VerifiedReceipt,
    VerifiedStatusToken,
    parse_root_keys,
    verify_receipt,
    verify_status_token,
)
from .subjects import SubjectMap
from .views import (
    DID,
    DIGEST,
    DIGEST_NORMALIZATION,
    ENDPOINT,
    ENDPOINT_NORMALIZATION,
    RecordView,
    normalize_digest,
    normalize_endpoint,
)

__all__ = [
    "AmbiguousEntry",
    "AnsLogResolver",
    "AnsV2Resolver",
    "CATALOG_MEDIA_TYPE",
    "CatalogResolver",
    "DEFAULT_KEY_MAP",
    "DEFAULT_PATH",
    "DID",
    "DIGEST",
    "DIGEST_NORMALIZATION",
    "DnsAnswer",
    "DnsQuery",
    "DnsSvcbResolver",
    "DnsTxtResolver",
    "DnsZoneResolver",
    "DnspythonQuery",
    "DohQuery",
    "ENDPOINT",
    "ENDPOINT_NORMALIZATION",
    "HttpByIdResolver",
    "KNOWN_SUBJECT_RESOLVE_PATH",
    "KnownSubjectResolver",
    "NandaIndexV2Resolver",
    "OUTCOME_AMBIGUOUS_ENTRY",
    "OUTCOME_AMBIGUOUS_RRSET",
    "OUTCOME_EXPIRED",
    "OUTCOME_NESTED_NOT_READ",
    "OUTCOME_NO_BADGE",
    "OUTCOME_NO_CATALOG",
    "OUTCOME_REDIRECTED",
    "OUTCOME_REVOKED",
    "RESOLUTION_PROFILE",
    "RESOLUTION_PROFILES",
    "ReceiptError",
    "RecordAdapter",
    "RecordView",
    "SubjectFn",
    "SubjectMap",
    "SvcParamKeyMap",
    "SvcbRow",
    "VerifiedReceipt",
    "VerifiedStatusToken",
    "WELL_KNOWN_CATALOG_PATH",
    "a2a_interface_url",
    "agent_name_subject",
    "air_identifier",
    "ans_agent_adapter",
    "binds_by_did",
    "default_adapter",
    "entry_to_view",
    "fetch_view",
    "identity_ansname",
    "identity_identifier",
    "identity_locator",
    "identity_owner",
    "latest_entries",
    "looks_absent",
    "normalize_digest",
    "normalize_endpoint",
    "normalize_owner",
    "parse_root_keys",
    "reduce_ans_txt",
    "reduce_svcb_rows",
    "signed_record_adapter",
    "split_badge_url",
    "svcb_rows_from_text",
    "target_to_view",
    "txt_rows_from_text",
    "verified_did",
    "verify_signed_record",
    "SignedRecordCheck",
    "verify_receipt",
    "verify_status_token",
]
