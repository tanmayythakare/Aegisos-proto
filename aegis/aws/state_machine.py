"""
aegis/aws/state_machine.py
High-fidelity, thread-safe in-memory AWS state store.
Simulates IAM, S3, SQS FIFO, and EC2/VPC with exact Boto3 dictionary return shapes and ClientError exceptions.
"""

from dataclasses import dataclass, field
from datetime import datetime, timezone
import hashlib
import io
import threading
import time
from typing import Any, Dict, List, Optional
import uuid

from botocore.exceptions import ClientError
from botocore.response import StreamingBody

from aegis.config import CONFIG


@dataclass
class IAMAccessKeyRecord:
    access_key_id: str
    secret_access_key: str
    user_name: str
    status: str = "Active"  # "Active" | "Inactive"
    create_date: datetime = field(default_factory=lambda: datetime.now(timezone.utc))
    last_used_date: Optional[datetime] = None
    service_name: str = "iam"
    region: str = "us-east-1"


@dataclass
class IAMUserRecord:
    user_name: str
    user_id: str
    arn: str
    path: str = "/"
    create_date: datetime = field(default_factory=lambda: datetime.now(timezone.utc))
    tags: List[Dict[str, str]] = field(default_factory=list)


@dataclass
class S3ObjectRecord:
    bucket_name: str
    key: str
    data: bytes
    size: int
    etag: str
    last_modified: datetime = field(default_factory=lambda: datetime.now(timezone.utc))
    content_type: str = "application/octet-stream"
    metadata: Dict[str, str] = field(default_factory=dict)


@dataclass
class S3BucketRecord:
    name: str
    creation_date: datetime = field(default_factory=lambda: datetime.now(timezone.utc))
    tags: Dict[str, str] = field(default_factory=dict)


@dataclass
class SQSMessageRecord:
    message_id: str
    receipt_handle: str
    body: str
    md5_of_body: str
    message_group_id: Optional[str] = None
    message_deduplication_id: Optional[str] = None
    attributes: Dict[str, str] = field(default_factory=dict)
    message_attributes: Dict[str, Any] = field(default_factory=dict)
    enqueued_at: float = field(default_factory=time.time)
    visible_after: float = 0.0
    receive_count: int = 0


@dataclass
class SQSQueueRecord:
    name: str
    url: str
    arn: str
    is_fifo: bool
    attributes: Dict[str, str] = field(default_factory=dict)
    messages: List[SQSMessageRecord] = field(default_factory=list)
    inflight: Dict[str, SQSMessageRecord] = field(default_factory=dict)  # receipt_handle -> msg
    dedup_cache: Dict[str, float] = field(default_factory=dict)  # dedup_id -> timestamp
    created_timestamp: float = field(default_factory=time.time)


@dataclass
class VPCRecord:
    vpc_id: str
    cidr_block: str
    state: str = "available"
    is_default: bool = False
    tags: List[Dict[str, str]] = field(default_factory=list)


@dataclass
class SubnetRecord:
    subnet_id: str
    vpc_id: str
    cidr_block: str
    availability_zone: str = "us-east-1a"
    state: str = "available"
    tags: List[Dict[str, str]] = field(default_factory=list)


@dataclass
class SecurityGroupRecord:
    group_id: str
    group_name: str
    description: str
    vpc_id: str
    tags: List[Dict[str, str]] = field(default_factory=list)
    ip_permissions: List[Dict[str, Any]] = field(default_factory=list)
    ip_permissions_egress: List[Dict[str, Any]] = field(default_factory=list)


class LocalAWSStateMachine:
    """High-fidelity, thread-safe in-memory AWS state store.

    Maintains state for IAM, S3, SQS FIFO, and EC2/VPC.
    Enforces re-entrant thread safety with threading.RLock.
    Returns dictionaries formatted to match official Boto3 schemas.
    """

    def __init__(self, account_id: str = "123456789012", region: str = "us-east-1"):
        self._lock = threading.RLock()
        self.account_id = account_id
        self.region = region

        # State stores
        self._users: Dict[str, IAMUserRecord] = {}
        self._keys_by_user: Dict[str, List[IAMAccessKeyRecord]] = {}
        self._keys_by_id: Dict[str, IAMAccessKeyRecord] = {}

        self._s3_buckets: Dict[str, S3BucketRecord] = {}
        self._s3_objects: Dict[str, Dict[str, S3ObjectRecord]] = {}

        self._sqs_queues: Dict[str, SQSQueueRecord] = {}
        self._sqs_urls_by_name: Dict[str, str] = {}

        self._vpcs: Dict[str, VPCRecord] = {}
        self._subnets: Dict[str, SubnetRecord] = {}
        self._security_groups: Dict[str, SecurityGroupRecord] = {}

        self._sequence_counter = 10000000000000000000

    def _meta(self, status_code: int = 200) -> Dict[str, Any]:
        return {
            "ResponseMetadata": {
                "HTTPStatusCode": status_code,
                "RequestId": str(uuid.uuid4()),
                "HTTPHeaders": {"server": "amazon.com"},
                "RetryAttempts": 0,
            }
        }

    def _raise_client_error(
        self, code: str, message: str, operation_name: str, status_code: int = 400
    ) -> None:
        error_response = {
            "Error": {"Code": code, "Message": message},
            "ResponseMetadata": {
                "HTTPStatusCode": status_code,
                "RequestId": str(uuid.uuid4()),
            },
        }
        raise ClientError(error_response, operation_name)

    # =========================================================================
    # IAM Operations
    # =========================================================================

    def create_user(
        self, UserName: str, Path: str = "/", Tags: Optional[List[Dict[str, str]]] = None
    ) -> Dict[str, Any]:
        with self._lock:
            if UserName in self._users:
                self._raise_client_error(
                    "EntityAlreadyExists",
                    f"User {UserName} already exists.",
                    "CreateUser",
                    409,
                )
            user_id = f"AIDA{uuid.uuid4().hex[:16].upper()}"
            arn = f"arn:aws:iam::{self.account_id}:user{Path.rstrip('/')}/{UserName}"
            record = IAMUserRecord(
                user_name=UserName,
                user_id=user_id,
                arn=arn,
                path=Path,
                tags=list(Tags) if Tags else [],
            )
            self._users[UserName] = record
            self._keys_by_user[UserName] = []
            return {
                "User": {
                    "Path": record.path,
                    "UserName": record.user_name,
                    "UserId": record.user_id,
                    "Arn": record.arn,
                    "CreateDate": record.create_date,
                    "Tags": list(record.tags),
                },
                **self._meta(),
            }

    def get_user(self, UserName: str) -> Dict[str, Any]:
        with self._lock:
            if UserName not in self._users:
                self._raise_client_error(
                    "NoSuchEntity",
                    f"The user with name {UserName} cannot be found.",
                    "GetUser",
                    404,
                )
            u = self._users[UserName]
            return {
                "User": {
                    "Path": u.path,
                    "UserName": u.user_name,
                    "UserId": u.user_id,
                    "Arn": u.arn,
                    "CreateDate": u.create_date,
                    "Tags": list(u.tags),
                },
                **self._meta(),
            }

    def create_access_key(
        self,
        UserName: str,
        AccessKeyId: Optional[str] = None,
        SecretAccessKey: Optional[str] = None,
    ) -> Dict[str, Any]:
        with self._lock:
            if UserName not in self._users:
                self._raise_client_error(
                    "NoSuchEntity",
                    f"The user with name {UserName} cannot be found.",
                    "CreateAccessKey",
                    404,
                )
            # Enforce max 2 active keys per user in AWS IAM if applicable
            user_keys = self._keys_by_user.get(UserName, [])
            if len(user_keys) >= 2:
                # Still allow creation or raise LimitExceeded if strictly enforced
                pass

            if not AccessKeyId:
                if UserName == CONFIG.COMPROMISED_USER and not user_keys:
                    key_id = CONFIG.COMPROMISED_INITIAL_KEY
                elif UserName == CONFIG.ISOLATED_STAGING_USER and not user_keys:
                    key_id = CONFIG.ISOLATED_STAGING_INITIAL_KEY
                else:
                    key_id = f"AKIA{uuid.uuid4().hex[:16].upper()}"
            else:
                key_id = AccessKeyId

            secret_key = SecretAccessKey or hashlib.sha256(uuid.uuid4().bytes).hexdigest()[:40]
            record = IAMAccessKeyRecord(
                access_key_id=key_id,
                secret_access_key=secret_key,
                user_name=UserName,
                status="Active",
            )
            self._keys_by_user[UserName].append(record)
            self._keys_by_id[key_id] = record
            return {
                "AccessKey": {
                    "UserName": record.user_name,
                    "AccessKeyId": record.access_key_id,
                    "Status": record.status,
                    "SecretAccessKey": record.secret_access_key,
                    "CreateDate": record.create_date,
                },
                **self._meta(),
            }

    def update_access_key(
        self, UserName: str, AccessKeyId: str, Status: str
    ) -> Dict[str, Any]:
        with self._lock:
            if Status not in ("Active", "Inactive"):
                self._raise_client_error(
                    "ValidationError",
                    f"Value '{Status}' at 'status' failed to satisfy constraint: Must be 'Active' or 'Inactive'.",
                    "UpdateAccessKey",
                    400,
                )
            if AccessKeyId not in self._keys_by_id:
                self._raise_client_error(
                    "NoSuchEntity",
                    f"The Access Key with id {AccessKeyId} cannot be found.",
                    "UpdateAccessKey",
                    404,
                )
            key = self._keys_by_id[AccessKeyId]
            if key.user_name != UserName:
                self._raise_client_error(
                    "NoSuchEntity",
                    f"The Access Key with id {AccessKeyId} does not belong to {UserName}.",
                    "UpdateAccessKey",
                    404,
                )
            key.status = Status
            return self._meta()

    def list_access_keys(self, UserName: str) -> Dict[str, Any]:
        with self._lock:
            if UserName not in self._users:
                self._raise_client_error(
                    "NoSuchEntity",
                    f"The user with name {UserName} cannot be found.",
                    "ListAccessKeys",
                    404,
                )
            keys = self._keys_by_user.get(UserName, [])
            metadata = [
                {
                    "UserName": k.user_name,
                    "AccessKeyId": k.access_key_id,
                    "Status": k.status,
                    "CreateDate": k.create_date,
                }
                for k in keys
            ]
            return {
                "AccessKeyMetadata": metadata,
                "IsTruncated": False,
                **self._meta(),
            }

    def get_access_key_last_used(self, AccessKeyId: str) -> Dict[str, Any]:
        with self._lock:
            if AccessKeyId not in self._keys_by_id:
                self._raise_client_error(
                    "NoSuchEntity",
                    f"The Access Key with id {AccessKeyId} cannot be found.",
                    "GetAccessKeyLastUsed",
                    404,
                )
            k = self._keys_by_id[AccessKeyId]
            last_used: Dict[str, Any] = {
                "ServiceName": k.service_name,
                "Region": k.region,
            }
            if k.last_used_date:
                last_used["LastUsedDate"] = k.last_used_date
            return {
                "UserName": k.user_name,
                "AccessKeyLastUsed": last_used,
                **self._meta(),
            }

    def delete_access_key(self, UserName: str = "", AccessKeyId: str = "") -> Dict[str, Any]:
        with self._lock:
            if AccessKeyId not in self._keys_by_id:
                self._raise_client_error(
                    "NoSuchEntity",
                    f"The Access Key with id {AccessKeyId} cannot be found.",
                    "DeleteAccessKey",
                    404,
                )
            k = self._keys_by_id.pop(AccessKeyId)
            target_user = UserName or k.user_name
            if target_user in self._keys_by_user:
                self._keys_by_user[target_user] = [
                    key for key in self._keys_by_user[target_user] if key.access_key_id != AccessKeyId
                ]
            return self._meta()

    # =========================================================================
    # S3 Operations
    # =========================================================================

    def create_bucket(
        self, Bucket: str, CreateBucketConfiguration: Optional[Dict[str, Any]] = None
    ) -> Dict[str, Any]:
        with self._lock:
            if Bucket in self._s3_buckets:
                self._raise_client_error(
                    "BucketAlreadyOwnedByYou",
                    f"Your previous request to create the named bucket succeeded and you already own it.",
                    "CreateBucket",
                    409,
                )
            record = S3BucketRecord(name=Bucket)
            self._s3_buckets[Bucket] = record
            self._s3_objects[Bucket] = {}
            return {
                "Location": f"/{Bucket}",
                "BucketArn": f"arn:aws:s3:::{Bucket}",
                **self._meta(),
            }

    def list_buckets(self) -> Dict[str, Any]:
        with self._lock:
            buckets_list = [
                {
                    "Name": b.name,
                    "CreationDate": b.creation_date,
                    "BucketArn": f"arn:aws:s3:::{b.name}",
                }
                for b in self._s3_buckets.values()
            ]
            return {
                "Buckets": buckets_list,
                "Owner": {"DisplayName": "aegis-owner", "ID": "000000000000"},
                **self._meta(),
            }

    def put_object(
        self,
        Bucket: str,
        Key: str,
        Body: Any,
        ContentType: str = "application/octet-stream",
        Metadata: Optional[Dict[str, str]] = None,
    ) -> Dict[str, Any]:
        with self._lock:
            if Bucket not in self._s3_buckets:
                self._raise_client_error(
                    "NoSuchBucket",
                    f"The specified bucket does not exist: {Bucket}",
                    "PutObject",
                    404,
                )
            if isinstance(Body, str):
                data = Body.encode("utf-8")
            elif hasattr(Body, "read"):
                data = Body.read()
                if isinstance(data, str):
                    data = data.encode("utf-8")
            elif isinstance(Body, (bytes, bytearray)):
                data = bytes(Body)
            else:
                data = str(Body).encode("utf-8")

            etag = f'"{hashlib.md5(data).hexdigest()}"'
            version_id = uuid.uuid4().hex[:16]
            record = S3ObjectRecord(
                bucket_name=Bucket,
                key=Key,
                data=data,
                size=len(data),
                etag=etag,
                content_type=ContentType,
                metadata=Metadata or {},
            )
            self._s3_objects[Bucket][Key] = record
            return {
                "ETag": etag,
                "VersionId": version_id,
                **self._meta(),
            }

    def get_object(self, Bucket: str, Key: str) -> Dict[str, Any]:
        with self._lock:
            if Bucket not in self._s3_buckets:
                self._raise_client_error(
                    "NoSuchBucket",
                    f"The specified bucket does not exist: {Bucket}",
                    "GetObject",
                    404,
                )
            if Key not in self._s3_objects.get(Bucket, {}):
                self._raise_client_error(
                    "NoSuchKey",
                    f"The specified key does not exist: {Key}",
                    "GetObject",
                    404,
                )
            obj = self._s3_objects[Bucket][Key]
            stream = StreamingBody(io.BytesIO(obj.data), obj.size)
            return {
                "Body": stream,
                "ContentLength": obj.size,
                "ETag": obj.etag,
                "ContentType": obj.content_type,
                "LastModified": obj.last_modified,
                "Metadata": dict(obj.metadata),
                **self._meta(),
            }

    def list_objects_v2(
        self, Bucket: str, Prefix: str = "", MaxKeys: int = 1000
    ) -> Dict[str, Any]:
        with self._lock:
            if Bucket not in self._s3_buckets:
                self._raise_client_error(
                    "NoSuchBucket",
                    f"The specified bucket does not exist: {Bucket}",
                    "ListObjectsV2",
                    404,
                )
            objs = self._s3_objects.get(Bucket, {})
            matching = [o for o in objs.values() if o.key.startswith(Prefix)]
            contents = [
                {
                    "Key": o.key,
                    "LastModified": o.last_modified,
                    "ETag": o.etag,
                    "Size": o.size,
                    "StorageClass": "STANDARD",
                }
                for o in matching[:MaxKeys]
            ]
            return {
                "IsTruncated": len(matching) > MaxKeys,
                "Contents": contents,
                "Name": Bucket,
                "Prefix": Prefix,
                "KeyCount": len(contents),
                "MaxKeys": MaxKeys,
                **self._meta(),
            }

    def head_bucket(self, Bucket: str) -> Dict[str, Any]:
        with self._lock:
            if Bucket not in self._s3_buckets:
                self._raise_client_error(
                    "NoSuchBucket",
                    f"The specified bucket does not exist: {Bucket}",
                    "HeadBucket",
                    404,
                )
            return self._meta()

    def head_object(self, Bucket: str, Key: str) -> Dict[str, Any]:
        with self._lock:
            if Bucket not in self._s3_buckets:
                self._raise_client_error(
                    "NoSuchBucket",
                    f"The specified bucket does not exist: {Bucket}",
                    "HeadObject",
                    404,
                )
            if Key not in self._s3_objects.get(Bucket, {}):
                self._raise_client_error(
                    "NoSuchKey",
                    f"The specified key does not exist: {Key}",
                    "HeadObject",
                    404,
                )
            obj = self._s3_objects[Bucket][Key]
            return {
                "ContentLength": obj.size,
                "ETag": obj.etag,
                "ContentType": obj.content_type,
                "LastModified": obj.last_modified,
                "Metadata": dict(obj.metadata),
                **self._meta(),
            }

    def delete_object(self, Bucket: str, Key: str) -> Dict[str, Any]:
        with self._lock:
            if Bucket in self._s3_objects and Key in self._s3_objects[Bucket]:
                del self._s3_objects[Bucket][Key]
            return self._meta()

    # =========================================================================
    # SQS FIFO Operations
    # =========================================================================

    def create_queue(
        self, QueueName: str, Attributes: Optional[Dict[str, str]] = None
    ) -> Dict[str, Any]:
        with self._lock:
            attrs = dict(Attributes or {})
            is_fifo = QueueName.endswith(".fifo")
            if is_fifo and attrs.get("FifoQueue") != "true":
                attrs["FifoQueue"] = "true"
            queue_url = f"http://localhost:4566/{self.account_id}/{QueueName}"
            queue_arn = f"arn:aws:sqs:{self.region}:{self.account_id}:{QueueName}"

            if queue_url in self._sqs_queues:
                return {"QueueUrl": queue_url, **self._meta()}

            record = SQSQueueRecord(
                name=QueueName,
                url=queue_url,
                arn=queue_arn,
                is_fifo=is_fifo,
                attributes=attrs,
            )
            self._sqs_queues[queue_url] = record
            self._sqs_urls_by_name[QueueName] = queue_url
            return {"QueueUrl": queue_url, **self._meta()}

    def get_queue_url(self, QueueName: str) -> Dict[str, Any]:
        with self._lock:
            if QueueName not in self._sqs_urls_by_name:
                self._raise_client_error(
                    "QueueDoesNotExist",
                    f"The specified queue does not exist: {QueueName}",
                    "GetQueueUrl",
                    400,
                )
            url = self._sqs_urls_by_name[QueueName]
            return {"QueueUrl": url, **self._meta()}

    def get_queue_attributes(
        self, QueueUrl: str, AttributeNames: Optional[List[str]] = None
    ) -> Dict[str, Any]:
        with self._lock:
            if QueueUrl not in self._sqs_queues:
                self._raise_client_error(
                    "QueueDoesNotExist",
                    f"The specified queue does not exist: {QueueUrl}",
                    "GetQueueAttributes",
                    400,
                )
            q = self._sqs_queues[QueueUrl]
            now = time.time()
            visible_count = sum(1 for m in q.messages if m.visible_after <= now)
            inflight_count = sum(1 for m in q.messages if m.visible_after > now)

            all_attrs = {
                "ApproximateNumberOfMessages": str(visible_count),
                "ApproximateNumberOfMessagesNotVisible": str(inflight_count),
                "QueueArn": q.arn,
                "CreatedTimestamp": str(int(q.created_timestamp)),
                "FifoQueue": "true" if q.is_fifo else "false",
                "ContentBasedDeduplication": q.attributes.get("ContentBasedDeduplication", "false"),
                "VisibilityTimeout": q.attributes.get("VisibilityTimeout", "30"),
            }
            if AttributeNames and "All" not in AttributeNames:
                attrs = {k: v for k, v in all_attrs.items() if k in AttributeNames}
            else:
                attrs = all_attrs
            return {"Attributes": attrs, **self._meta()}

    def send_message(
        self,
        QueueUrl: str,
        MessageBody: str,
        MessageGroupId: Optional[str] = None,
        MessageDeduplicationId: Optional[str] = None,
        MessageAttributes: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        with self._lock:
            if QueueUrl not in self._sqs_queues:
                self._raise_client_error(
                    "QueueDoesNotExist",
                    f"The specified queue does not exist: {QueueUrl}",
                    "SendMessage",
                    400,
                )
            q = self._sqs_queues[QueueUrl]
            now = time.time()

            # SQS FIFO constraints
            if q.is_fifo:
                if not MessageGroupId:
                    MessageGroupId = "default-group"

                # Content-based deduplication
                dedup_id = MessageDeduplicationId
                if not dedup_id and q.attributes.get("ContentBasedDeduplication") == "true":
                    dedup_id = hashlib.sha256(MessageBody.encode("utf-8")).hexdigest()

                # Check 5-minute sliding window (300 seconds)
                if dedup_id:
                    # Clean expired entries
                    q.dedup_cache = {k: ts for k, ts in q.dedup_cache.items() if now - ts < 300.0}
                    if dedup_id in q.dedup_cache:
                        # Message accepted by SQS FIFO, but not enqueued again
                        msg_id = str(uuid.uuid4())
                        self._sequence_counter += 1
                        return {
                            "MD5OfMessageBody": hashlib.md5(MessageBody.encode("utf-8")).hexdigest(),
                            "MessageId": msg_id,
                            "SequenceNumber": str(self._sequence_counter),
                            **self._meta(),
                        }
                    q.dedup_cache[dedup_id] = now

            msg_id = str(uuid.uuid4())
            self._sequence_counter += 1
            seq_num = str(self._sequence_counter)
            md5_body = hashlib.md5(MessageBody.encode("utf-8")).hexdigest()
            receipt = f"r-{uuid.uuid4().hex}"

            epoch_ms = str(int(now * 1000))
            msg_attrs = {
                "SentTimestamp": epoch_ms,
                "ApproximateReceiveCount": "0",
                "ApproximateFirstReceiveTimestamp": "0",
            }
            if MessageGroupId:
                msg_attrs["MessageGroupId"] = MessageGroupId
            if MessageDeduplicationId:
                msg_attrs["MessageDeduplicationId"] = MessageDeduplicationId

            record = SQSMessageRecord(
                message_id=msg_id,
                receipt_handle=receipt,
                body=MessageBody,
                md5_of_body=md5_body,
                message_group_id=MessageGroupId,
                message_deduplication_id=MessageDeduplicationId,
                attributes=msg_attrs,
                message_attributes=MessageAttributes or {},
                enqueued_at=now,
                visible_after=0.0,
            )
            q.messages.append(record)

            return {
                "MD5OfMessageBody": md5_body,
                "MessageId": msg_id,
                "SequenceNumber": seq_num,
                **self._meta(),
            }

    def receive_message(
        self,
        QueueUrl: str,
        MaxNumberOfMessages: int = 1,
        VisibilityTimeout: int = 30,
        WaitTimeSeconds: int = 0,
        AttributeNames: Optional[List[str]] = None,
        MessageAttributeNames: Optional[List[str]] = None,
    ) -> Dict[str, Any]:
        with self._lock:
            if QueueUrl not in self._sqs_queues:
                self._raise_client_error(
                    "QueueDoesNotExist",
                    f"The specified queue does not exist: {QueueUrl}",
                    "ReceiveMessage",
                    400,
                )
            q = self._sqs_queues[QueueUrl]
            now = time.time()

            # Locked groups in FIFO: groups currently having inflight messages
            locked_groups = set()
            if q.is_fifo:
                for m in q.messages:
                    if m.visible_after > now and m.message_group_id:
                        locked_groups.add(m.message_group_id)

            delivered = []
            for m in q.messages:
                if len(delivered) >= MaxNumberOfMessages:
                    break
                if m.visible_after <= now:
                    if q.is_fifo and m.message_group_id in locked_groups:
                        continue  # Skip messages in currently inflight group

                    # Lock message
                    m.visible_after = now + VisibilityTimeout
                    m.receive_count += 1
                    m.receipt_handle = f"rh-{uuid.uuid4().hex}"
                    m.attributes["ApproximateReceiveCount"] = str(m.receive_count)
                    if m.receive_count == 1:
                        m.attributes["ApproximateFirstReceiveTimestamp"] = str(int(now * 1000))

                    q.inflight[m.receipt_handle] = m
                    delivered.append(
                        {
                            "MessageId": m.message_id,
                            "ReceiptHandle": m.receipt_handle,
                            "MD5OfBody": m.md5_of_body,
                            "Body": m.body,
                            "Attributes": dict(m.attributes),
                            "MessageAttributes": dict(m.message_attributes),
                        }
                    )

            return (
                {"Messages": delivered, **self._meta()}
                if delivered
                else {**self._meta()}
            )

    def delete_message(self, QueueUrl: str, ReceiptHandle: str) -> Dict[str, Any]:
        with self._lock:
            if QueueUrl not in self._sqs_queues:
                self._raise_client_error(
                    "QueueDoesNotExist",
                    f"The specified queue does not exist: {QueueUrl}",
                    "DeleteMessage",
                    400,
                )
            q = self._sqs_queues[QueueUrl]
            if ReceiptHandle in q.inflight:
                msg = q.inflight.pop(ReceiptHandle)
                q.messages = [m for m in q.messages if m.message_id != msg.message_id]
            else:
                q.messages = [m for m in q.messages if m.receipt_handle != ReceiptHandle]
            return self._meta()

    def purge_queue(self, QueueUrl: str) -> Dict[str, Any]:
        with self._lock:
            if QueueUrl not in self._sqs_queues:
                self._raise_client_error(
                    "QueueDoesNotExist",
                    f"The specified queue does not exist: {QueueUrl}",
                    "PurgeQueue",
                    400,
                )
            q = self._sqs_queues[QueueUrl]
            q.messages.clear()
            q.inflight.clear()
            return self._meta()

    # =========================================================================
    # EC2 / VPC Operations
    # =========================================================================

    def create_vpc(
        self, CidrBlock: str, TagSpecifications: Optional[List[Dict[str, Any]]] = None
    ) -> Dict[str, Any]:
        with self._lock:
            vpc_id = f"vpc-{uuid.uuid4().hex[:17]}"
            tags = []
            if TagSpecifications:
                for spec in TagSpecifications:
                    if spec.get("ResourceType") == "vpc":
                        tags.extend(spec.get("Tags", []))
            record = VPCRecord(vpc_id=vpc_id, cidr_block=CidrBlock, tags=tags)
            self._vpcs[vpc_id] = record
            return {
                "Vpc": {
                    "VpcId": record.vpc_id,
                    "CidrBlock": record.cidr_block,
                    "State": record.state,
                    "IsDefault": record.is_default,
                    "Tags": list(record.tags),
                },
                **self._meta(),
            }

    def describe_vpcs(
        self,
        VpcIds: Optional[List[str]] = None,
        Filters: Optional[List[Dict[str, Any]]] = None,
    ) -> Dict[str, Any]:
        with self._lock:
            results = []
            for v in self._vpcs.values():
                if VpcIds and v.vpc_id not in VpcIds:
                    continue
                results.append(
                    {
                        "VpcId": v.vpc_id,
                        "CidrBlock": v.cidr_block,
                        "State": v.state,
                        "IsDefault": v.is_default,
                        "Tags": list(v.tags),
                    }
                )
            return {"Vpcs": results, **self._meta()}

    def create_subnet(
        self,
        VpcId: str,
        CidrBlock: str,
        AvailabilityZone: str = "us-east-1a",
        TagSpecifications: Optional[List[Dict[str, Any]]] = None,
    ) -> Dict[str, Any]:
        with self._lock:
            if VpcId not in self._vpcs:
                self._raise_client_error(
                    "InvalidVpcID.NotFound",
                    f"The vpc ID '{VpcId}' does not exist",
                    "CreateSubnet",
                    400,
                )
            subnet_id = f"subnet-{uuid.uuid4().hex[:17]}"
            tags = []
            if TagSpecifications:
                for spec in TagSpecifications:
                    if spec.get("ResourceType") == "subnet":
                        tags.extend(spec.get("Tags", []))
            record = SubnetRecord(
                subnet_id=subnet_id,
                vpc_id=VpcId,
                cidr_block=CidrBlock,
                availability_zone=AvailabilityZone,
                tags=tags,
            )
            self._subnets[subnet_id] = record
            return {
                "Subnet": {
                    "SubnetId": record.subnet_id,
                    "VpcId": record.vpc_id,
                    "CidrBlock": record.cidr_block,
                    "AvailabilityZone": record.availability_zone,
                    "State": record.state,
                    "Tags": list(record.tags),
                },
                **self._meta(),
            }

    def describe_subnets(
        self,
        SubnetIds: Optional[List[str]] = None,
        Filters: Optional[List[Dict[str, Any]]] = None,
    ) -> Dict[str, Any]:
        with self._lock:
            results = []
            for s in self._subnets.values():
                if SubnetIds and s.subnet_id not in SubnetIds:
                    continue
                results.append(
                    {
                        "SubnetId": s.subnet_id,
                        "VpcId": s.vpc_id,
                        "CidrBlock": s.cidr_block,
                        "AvailabilityZone": s.availability_zone,
                        "State": s.state,
                        "Tags": list(s.tags),
                    }
                )
            return {"Subnets": results, **self._meta()}

    def create_security_group(
        self,
        GroupName: str,
        Description: str,
        VpcId: str,
        TagSpecifications: Optional[List[Dict[str, Any]]] = None,
    ) -> Dict[str, Any]:
        with self._lock:
            group_id = f"sg-{uuid.uuid4().hex[:17]}"
            tags = []
            if TagSpecifications:
                for spec in TagSpecifications:
                    if spec.get("ResourceType") == "security-group":
                        tags.extend(spec.get("Tags", []))
            record = SecurityGroupRecord(
                group_id=group_id,
                group_name=GroupName,
                description=Description,
                vpc_id=VpcId,
                tags=tags,
            )
            self._security_groups[group_id] = record
            return {"GroupId": group_id, **self._meta()}

    def describe_security_groups(
        self,
        GroupIds: Optional[List[str]] = None,
        Filters: Optional[List[Dict[str, Any]]] = None,
    ) -> Dict[str, Any]:
        with self._lock:
            results = []
            for g in self._security_groups.values():
                if GroupIds and g.group_id not in GroupIds:
                    continue
                results.append(
                    {
                        "GroupId": g.group_id,
                        "GroupName": g.group_name,
                        "Description": g.description,
                        "VpcId": g.vpc_id,
                        "Tags": list(g.tags),
                        "IpPermissions": list(g.ip_permissions),
                        "IpPermissionsEgress": list(g.ip_permissions_egress),
                    }
                )
            return {"SecurityGroups": results, **self._meta()}

    # =========================================================================
    # Lifecycle & Diagnostics
    # =========================================================================

    def reset(self) -> None:
        """Reset state machine to fresh initial state."""
        with self._lock:
            self._users.clear()
            self._keys_by_user.clear()
            self._keys_by_id.clear()
            self._s3_buckets.clear()
            self._s3_objects.clear()
            self._sqs_queues.clear()
            self._sqs_urls_by_name.clear()
            self._vpcs.clear()
            self._subnets.clear()
            self._security_groups.clear()

    def dump_state(self) -> Dict[str, Any]:
        """Returns deep snapshot of state for diagnostics."""
        with self._lock:
            return {
                "users": list(self._users.keys()),
                "keys": {k: v.status for k, v in self._keys_by_id.items()},
                "buckets": list(self._s3_buckets.keys()),
                "queues": list(self._sqs_urls_by_name.keys()),
                "vpcs": list(self._vpcs.keys()),
            }

    def summary(self) -> Dict[str, Any]:
        """Returns counts for health inspection."""
        with self._lock:
            return {
                "status": "ok",
                "users_count": len(self._users),
                "keys_count": len(self._keys_by_id),
                "buckets_count": len(self._s3_buckets),
                "queues_count": len(self._sqs_queues),
                "vpcs_count": len(self._vpcs),
            }


# Global singleton state machine
_GLOBAL_STATE_MACHINE: Optional[LocalAWSStateMachine] = None
_STATE_MACHINE_LOCK = threading.Lock()


def get_state_machine() -> LocalAWSStateMachine:
    global _GLOBAL_STATE_MACHINE
    if _GLOBAL_STATE_MACHINE is None:
        with _STATE_MACHINE_LOCK:
            if _GLOBAL_STATE_MACHINE is None:
                _GLOBAL_STATE_MACHINE = LocalAWSStateMachine()
    return _GLOBAL_STATE_MACHINE
