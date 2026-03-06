# Common parameter names that often reference object IDs
ID_KEYS = [
    "id", "user", "user_id", "uid", "account", "account_id",
    "profile_id", "member_id", "customer_id", "order_id", "invoice_id",
    "doc_id", "document_id", "file_id", "post_id", "comment_id",
    "ticket_id", "report_id", "record_id", "object_id", "item_id",
    "pid", "cid", "rid", "oid", "ref", "reference",
]

# Numeric ID payloads to substitute
ID_PAYLOADS = [
    "0", "1", "2", "3", "4", "5",
    "9", "10", "99", "100",
    "999", "1000", "9999",
    "-1", "0x1", "1.0",
]

# UUID-style payloads
UUID_PAYLOADS = [
    "00000000-0000-0000-0000-000000000001",
    "00000000-0000-0000-0000-000000000002",
]
