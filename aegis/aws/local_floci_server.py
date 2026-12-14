"""
aegis/aws/local_floci_server.py
Embedded HTTP server listening on 127.0.0.1:4566 emulating AWS IAM, S3, SQS, and EC2.
Wire-compatible with official AWS CLI v2 and Boto3 SDK, supporting AWS Query XML,
S3 REST-XML, and modern SQS JSON protocols.
"""

from contextlib import contextmanager
from datetime import datetime, timezone
import hashlib
import html
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import io
import json
import logging
import re
import socket
import threading
import time
from typing import Any, Dict, List, Optional, Tuple
import urllib.parse
import uuid

from botocore.exceptions import ClientError

from aegis.aws.state_machine import LocalAWSStateMachine, get_state_machine
from aegis.config import CONFIG

logger = logging.getLogger("aegis.floci")

# AWS XML Namespaces
IAM_NAMESPACE = "https://iam.amazonaws.com/doc/2010-05-08/"
SQS_NAMESPACE = "http://queue.amazonaws.com/doc/2012-11-05/"
S3_NAMESPACE = "http://s3.amazonaws.com/doc/2006-03-01/"
EC2_NAMESPACE = "http://ec2.amazonaws.com/doc/2016-11-15/"


def _format_iso8601(dt: Optional[datetime] = None) -> str:
    if dt is None:
        dt = datetime.now(timezone.utc)
    return dt.strftime("%Y-%m-%dT%H:%M:%SZ")


def _format_iso8601_ms(dt: Optional[datetime] = None) -> str:
    if dt is None:
        dt = datetime.now(timezone.utc)
    return dt.strftime("%Y-%m-%dT%H:%M:%S.000Z")


def _parse_tag_specifications(params: Dict[str, Any]) -> List[Dict[str, Any]]:
    """Extracts TagSpecifications from AWS Query URL-encoded form parameters.

    Handles indexed format: TagSpecification.N.ResourceType and TagSpecification.N.Tag.M.Key/Value.
    """
    specs: Dict[int, Dict[str, Any]] = {}
    for k, v in params.items():
        m = re.match(r"^TagSpecification\.(\d+)\.(ResourceType|Tag\.(\d+)\.(Key|Value))$", k)
        if m:
            spec_idx = int(m.group(1))
            if spec_idx not in specs:
                specs[spec_idx] = {"ResourceType": "", "Tags": {}}
            field = m.group(2)
            if field == "ResourceType":
                specs[spec_idx]["ResourceType"] = v
            elif field.startswith("Tag."):
                tag_idx = int(m.group(3))
                tag_field = m.group(4)
                if tag_idx not in specs[spec_idx]["Tags"]:
                    specs[spec_idx]["Tags"][tag_idx] = {}
                specs[spec_idx]["Tags"][tag_idx][tag_field] = v

    result = []
    for spec_idx in sorted(specs.keys()):
        spec = specs[spec_idx]
        tags_list = []
        for tag_idx in sorted(spec["Tags"].keys()):
            t = spec["Tags"][tag_idx]
            if "Key" in t and "Value" in t:
                tags_list.append({"Key": t["Key"], "Value": t["Value"]})
        result.append({
            "ResourceType": spec["ResourceType"],
            "Tags": tags_list,
        })
    return result


def _format_tags_xml(tags: List[Dict[str, str]], indent: str = "      ") -> str:
    """Formats AWS EC2 <tagSet> list elements."""
    if not tags:
        return f"{indent}<tagSet/>"
    lines = [f"{indent}<tagSet>"]
    for t in tags:
        k = html.escape(str(t.get("Key", "")))
        v = html.escape(str(t.get("Value", "")))
        lines.append(f"{indent}  <item>")
        lines.append(f"{indent}    <key>{k}</key>")
        lines.append(f"{indent}    <value>{v}</value>")
        lines.append(f"{indent}  </item>")
    lines.append(f"{indent}</tagSet>")
    return "\n".join(lines)


def _format_subnet_xml(s: Dict[str, Any], indent: str = "    ") -> str:
    """Formats a single Subnet structure for CreateSubnet / DescribeSubnets."""
    subnet_id = html.escape(s.get("SubnetId", ""))
    vpc_id = html.escape(s.get("VpcId", ""))
    cidr = html.escape(s.get("CidrBlock", ""))
    state = html.escape(s.get("State", "available"))
    az = html.escape(s.get("AvailabilityZone", "us-east-1a"))
    tags = s.get("Tags", [])
    tag_xml = _format_tags_xml(tags, indent=f"{indent}  ")
    arn = f"arn:aws:ec2:us-east-1:123456789012:subnet/{subnet_id}"
    return (
        f"{indent}<subnetId>{subnet_id}</subnetId>\n"
        f"{indent}<state>{state}</state>\n"
        f"{indent}<vpcId>{vpc_id}</vpcId>\n"
        f"{indent}<cidrBlock>{cidr}</cidrBlock>\n"
        f"{indent}<availableIpAddressCount>251</availableIpAddressCount>\n"
        f"{indent}<availabilityZone>{az}</availabilityZone>\n"
        f"{indent}<availabilityZoneId>use1-az1</availabilityZoneId>\n"
        f"{indent}<defaultForAz>false</defaultForAz>\n"
        f"{indent}<mapPublicIpOnLaunch>false</mapPublicIpOnLaunch>\n"
        f"{indent}<ownerId>123456789012</ownerId>\n"
        f"{indent}<subnetArn>{arn}</subnetArn>\n"
        f"{tag_xml}"
    )


def _format_security_group_xml(g: Dict[str, Any], indent: str = "    ") -> str:
    """Formats a single SecurityGroup structure for DescribeSecurityGroups."""
    group_id = html.escape(g.get("GroupId", ""))
    group_name = html.escape(g.get("GroupName", ""))
    desc = html.escape(g.get("Description", ""))
    vpc_id = html.escape(g.get("VpcId", ""))
    arn = f"arn:aws:ec2:us-east-1:123456789012:security-group/{group_id}"
    tag_xml = _format_tags_xml(g.get("Tags", []), indent=f"{indent}  ")
    ip_perms_xml = f"{indent}  <ipPermissions/>"
    egress_xml = f"{indent}  <ipPermissionsEgress/>"

    return (
        f"{indent}<ownerId>123456789012</ownerId>\n"
        f"{indent}<groupId>{group_id}</groupId>\n"
        f"{indent}<groupName>{group_name}</groupName>\n"
        f"{indent}<groupDescription>{desc}</groupDescription>\n"
        f"{indent}<vpcId>{vpc_id}</vpcId>\n"
        f"{indent}<securityGroupArn>{arn}</securityGroupArn>\n"
        f"{ip_perms_xml}\n"
        f"{egress_xml}\n"
        f"{tag_xml}"
    )


class FlociRequestHandler(BaseHTTPRequestHandler):
    """HTTP request handler demultiplexing AWS Query XML, S3 REST XML, and SQS JSON."""

    server: "LocalFlociHTTPServer"

    # Suppress default noisy console access logging in tests
    def log_message(self, format: str, *args: Any) -> None:
        logger.debug("%s - - [%s] %s", self.address_string(), self.log_date_time_string(), format % args)

    def _send_xml(self, status_code: int, xml_content: str, request_id: Optional[str] = None) -> None:
        req_id = request_id or str(uuid.uuid4())
        encoded = xml_content.encode("utf-8")
        self.send_response(status_code)
        self.send_header("Content-Type", "text/xml; charset=utf-8")
        self.send_header("Content-Length", str(len(encoded)))
        self.send_header("x-amzn-RequestId", req_id)
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(encoded)

    def _send_json(self, status_code: int, data: Dict[str, Any]) -> None:
        encoded = json.dumps(data).encode("utf-8")
        self.send_response(status_code)
        self.send_header("Content-Type", "application/x-amz-json-1.0; charset=utf-8")
        self.send_header("Content-Length", str(len(encoded)))
        self.send_header("x-amzn-RequestId", str(uuid.uuid4()))
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(encoded)

    def _send_json_error(
        self,
        status_code: int,
        code: str,
        message: str,
        request_id: Optional[str] = None,
    ) -> None:
        req_id = request_id or str(uuid.uuid4())
        data = {
            "__type": code,
            "message": message,
            "Message": message,
        }
        encoded = json.dumps(data).encode("utf-8")
        self.send_response(status_code)
        self.send_header("Content-Type", "application/x-amz-json-1.0; charset=utf-8")
        self.send_header("Content-Length", str(len(encoded)))
        self.send_header("x-amzn-RequestId", req_id)
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(encoded)

    def _send_bytes(
        self,
        status_code: int,
        data: bytes,
        content_type: str = "application/octet-stream",
        headers: Optional[Dict[str, str]] = None,
    ) -> None:
        self.send_response(status_code)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(data)))
        if headers:
            for k, v in headers.items():
                self.send_header(k, v)
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(data)

    def _send_aws_error(
        self,
        status_code: int,
        code: str,
        message: str,
        namespace: str = IAM_NAMESPACE,
        request_id: Optional[str] = None,
    ) -> None:
        req_id = request_id or str(uuid.uuid4())
        error_xml = (
            f'<ErrorResponse xmlns="{namespace}">\n'
            f"  <Error>\n"
            f"    <Type>Sender</Type>\n"
            f"    <Code>{html.escape(code)}</Code>\n"
            f"    <Message>{html.escape(message)}</Message>\n"
            f"  </Error>\n"
            f"  <RequestId>{req_id}</RequestId>\n"
            f"</ErrorResponse>"
        )
        self._send_xml(status_code, error_xml, request_id=req_id)

    def _send_s3_error(
        self, status_code: int, code: str, message: str, resource: str = ""
    ) -> None:
        req_id = str(uuid.uuid4())
        error_xml = (
            f'<?xml version="1.0" encoding="UTF-8"?>\n'
            f"<Error>\n"
            f"  <Code>{html.escape(code)}</Code>\n"
            f"  <Message>{html.escape(message)}</Message>\n"
            f"  <Resource>{html.escape(resource)}</Resource>\n"
            f"  <RequestId>{req_id}</RequestId>\n"
            f"  <HostId>aegis-floci-host</HostId>\n"
            f"</Error>"
        )
        self._send_xml(status_code, error_xml, request_id=req_id)

    # -------------------------------------------------------------------------
    # Authentication & Credential Verification
    # -------------------------------------------------------------------------

    def _extract_access_key_id(self) -> Optional[str]:
        auth = self.headers.get("Authorization", "")
        if auth:
            m = re.search(r"Credential=([A-Za-z0-9_\-]+)/", auth)
            if m:
                return m.group(1)
            m2 = re.search(r"AWSAccessKeyId=([A-Za-z0-9_\-]+)", auth)
            if m2:
                return m2.group(1)
        parsed = urllib.parse.urlparse(self.path)
        qp = urllib.parse.parse_qs(parsed.query)
        cred = qp.get("X-Amz-Credential", [None])[0]
        if cred:
            parts = cred.split("/")
            if parts:
                return parts[0]
        return qp.get("AWSAccessKeyId", [None])[0]

    def _check_auth_token_valid(self) -> bool:
        """Enforces AWS credential status invariants (Active vs Inactive)."""
        key_id = self._extract_access_key_id()
        if not key_id:
            return True
        key_record = self.server.state_machine._keys_by_id.get(key_id)
        if key_record and key_record.status == "Inactive":
            parsed = urllib.parse.urlparse(self.path)
            content_type = self.headers.get("Content-Type", "")
            target_header = self.headers.get("X-Amz-Target", "")
            if "json" in content_type or target_header:
                self._send_json_error(
                    403,
                    "InvalidClientTokenId",
                    "The security token included in the request is invalid.",
                )
            elif (
                parsed.path.startswith("/company-")
                or parsed.path.startswith("/aegis-")
                or "s3" in self.path
                or parsed.path in ("/", "")
            ):
                self._send_s3_error(
                    403,
                    "InvalidClientTokenId",
                    "The security token included in the request is invalid.",
                    resource=parsed.path,
                )
            else:
                self._send_aws_error(
                    403,
                    "InvalidClientTokenId",
                    "The security token included in the request is invalid.",
                )
            return False
        return True

    # -------------------------------------------------------------------------
    # HTTP Method Handlers
    # -------------------------------------------------------------------------

    def do_GET(self) -> None:
        parsed = urllib.parse.urlparse(self.path)
        path = parsed.path
        query_params = urllib.parse.parse_qs(parsed.query)

        # 1. Health & Control Endpoints
        if path in ("/health", "/_floci/health"):
            state = self.server.state_machine.summary()
            self._send_json(200, state)
            return

        if path == "/_floci/state":
            self._send_json(200, self.server.state_machine.dump_state())
            return

        # Enforce credential validity for operational AWS APIs
        if not self._check_auth_token_valid():
            return

        # 2. S3 List Buckets (GET /)
        if path in ("/", ""):
            # Check if this is an AWS Query GET request (e.g. ?Action=...)
            action = query_params.get("Action", [None])[0]
            if action:
                params = {k: v[0] for k, v in query_params.items()}
                self._dispatch_query_action(action, params)
                return

            # S3 List Buckets
            res = self.server.state_machine.list_buckets()
            buckets_xml = []
            for b in res.get("Buckets", []):
                cdate = (
                    _format_iso8601_ms(b["CreationDate"])
                    if isinstance(b.get("CreationDate"), datetime)
                    else str(b.get("CreationDate", _format_iso8601_ms()))
                )
                buckets_xml.append(
                    f"    <Bucket>\n"
                    f"      <Name>{html.escape(b['Name'])}</Name>\n"
                    f"      <CreationDate>{cdate}</CreationDate>\n"
                    f"    </Bucket>"
                )
            xml = (
                f'<ListAllMyBucketsResult xmlns="{S3_NAMESPACE}">\n'
                f"  <Owner>\n"
                f"    <ID>000000000000</ID>\n"
                f"    <DisplayName>aegis-owner</DisplayName>\n"
                f"  </Owner>\n"
                f"  <Buckets>\n"
                f"{chr(10).join(buckets_xml)}\n"
                f"  </Buckets>\n"
                f"</ListAllMyBucketsResult>"
            )
            self._send_xml(200, xml)
            return

        # 3. S3 Bucket / Object GET
        parts = [p for p in path.strip("/").split("/") if p]
        if len(parts) == 1:
            # S3 ListObjectsV2: GET /<bucket>?list-type=2
            bucket = parts[0]
            prefix = query_params.get("prefix", [""])[0]
            try:
                res = self.server.state_machine.list_objects_v2(Bucket=bucket, Prefix=prefix)
                contents_xml = []
                for o in res.get("Contents", []):
                    mdate = (
                        _format_iso8601_ms(o["LastModified"])
                        if isinstance(o.get("LastModified"), datetime)
                        else str(o.get("LastModified", _format_iso8601_ms()))
                    )
                    etag = o.get("ETag", "").strip('"')
                    contents_xml.append(
                        f"  <Contents>\n"
                        f"    <Key>{html.escape(o['Key'])}</Key>\n"
                        f"    <LastModified>{mdate}</LastModified>\n"
                        f"    <ETag>&quot;{etag}&quot;</ETag>\n"
                        f"    <Size>{o.get('Size', 0)}</Size>\n"
                        f"    <StorageClass>STANDARD</StorageClass>\n"
                        f"  </Contents>"
                    )
                xml = (
                    f'<ListBucketResult xmlns="{S3_NAMESPACE}">\n'
                    f"  <Name>{html.escape(bucket)}</Name>\n"
                    f"  <Prefix>{html.escape(prefix)}</Prefix>\n"
                    f"  <KeyCount>{len(contents_xml)}</KeyCount>\n"
                    f"  <MaxKeys>1000</MaxKeys>\n"
                    f"  <IsTruncated>false</IsTruncated>\n"
                    f"{chr(10).join(contents_xml)}\n"
                    f"</ListBucketResult>"
                )
                self._send_xml(200, xml)
                if hasattr(self.server, "on_action_event") and callable(self.server.on_action_event):
                    try:
                        self.server.on_action_event("S3BucketAccess", {"Bucket": bucket, "Path": path})
                    except Exception as _cb_err:
                        logger.warning("Error in on_action_event S3BucketAccess: %s", _cb_err)
            except ClientError as e:
                code = e.response.get("Error", {}).get("Code", "NoSuchBucket")
                msg = e.response.get("Error", {}).get("Message", str(e))
                self._send_s3_error(404, code, msg, resource=bucket)
            return

        elif len(parts) >= 2:
            # S3 GetObject: GET /<bucket>/<key...>
            bucket = parts[0]
            key = "/".join(parts[1:])
            try:
                res = self.server.state_machine.get_object(Bucket=bucket, Key=key)
                body_bytes = res["Body"].read()
                headers = {
                    "ETag": res["ETag"],
                    "x-amz-request-id": str(uuid.uuid4()),
                }
                self._send_bytes(
                    200, body_bytes, content_type=res.get("ContentType", "application/octet-stream"), headers=headers
                )
                if hasattr(self.server, "on_action_event") and callable(self.server.on_action_event):
                    try:
                        self.server.on_action_event("S3ObjectAccess", {"Bucket": bucket, "Key": key})
                    except Exception as _cb_err:
                        logger.warning("Error in on_action_event S3ObjectAccess: %s", _cb_err)
            except ClientError as e:
                code = e.response.get("Error", {}).get("Code", "NoSuchKey")
                msg = e.response.get("Error", {}).get("Message", str(e))
                self._send_s3_error(404, code, msg, resource=f"/{bucket}/{key}")
            return

        self._send_aws_error(404, "InvalidAction", f"Resource not found: {path}")

    def do_HEAD(self) -> None:
        if not self._check_auth_token_valid():
            return
        parsed = urllib.parse.urlparse(self.path)
        parts = [p for p in parsed.path.strip("/").split("/") if p]
        if len(parts) == 1:
            try:
                self.server.state_machine.head_bucket(Bucket=parts[0])
                self.send_response(200)
                self.send_header("Content-Length", "0")
                self.end_headers()
            except ClientError:
                self.send_response(404)
                self.end_headers()
        elif len(parts) >= 2:
            bucket = parts[0]
            key = "/".join(parts[1:])
            try:
                res = self.server.state_machine.head_object(Bucket=bucket, Key=key)
                self.send_response(200)
                self.send_header("ETag", res["ETag"])
                self.send_header("Content-Length", str(res["ContentLength"]))
                self.send_header("Content-Type", res["ContentType"])
                self.end_headers()
            except ClientError:
                self.send_response(404)
                self.end_headers()
        else:
            self.send_response(404)
            self.end_headers()

    def do_PUT(self) -> None:
        if not self._check_auth_token_valid():
            return
        try:
            content_length = int(self.headers.get("Content-Length", 0))
            if content_length < 0:
                raise ValueError("Content-Length must be non-negative")
        except ValueError as e:
            self._send_aws_error(400, "InvalidParameterValue", f"Invalid Content-Length header: {e}")
            return
        body = self.rfile.read(content_length) if content_length > 0 else b""
        parsed = urllib.parse.urlparse(self.path)
        parts = [p for p in parsed.path.strip("/").split("/") if p]

        if len(parts) == 1:
            # S3 CreateBucket: PUT /<bucket>
            bucket = parts[0]
            try:
                self.server.state_machine.create_bucket(Bucket=bucket)
                self.send_response(200)
                self.send_header("Location", f"/{bucket}")
                self.send_header("Content-Length", "0")
                self.send_header("x-amz-request-id", str(uuid.uuid4()))
                self.end_headers()
            except ClientError as e:
                code = e.response.get("Error", {}).get("Code", "BucketAlreadyExists")
                msg = e.response.get("Error", {}).get("Message", str(e))
                self._send_s3_error(409, code, msg, resource=f"/{bucket}")
            return

        elif len(parts) >= 2:
            # S3 PutObject: PUT /<bucket>/<key...>
            bucket = parts[0]
            key = "/".join(parts[1:])
            content_type = self.headers.get("Content-Type", "application/octet-stream")
            try:
                res = self.server.state_machine.put_object(
                    Bucket=bucket, Key=key, Body=body, ContentType=content_type
                )
                self.send_response(200)
                self.send_header("ETag", res["ETag"])
                self.send_header("Content-Length", "0")
                self.send_header("x-amz-request-id", str(uuid.uuid4()))
                self.end_headers()
            except ClientError as e:
                code = e.response.get("Error", {}).get("Code", "NoSuchBucket")
                msg = e.response.get("Error", {}).get("Message", str(e))
                self._send_s3_error(404, code, msg, resource=f"/{bucket}/{key}")
            return

        self._send_aws_error(400, "InvalidRequest", "Malformed S3 PUT path")

    def do_DELETE(self) -> None:
        if not self._check_auth_token_valid():
            return
        parsed = urllib.parse.urlparse(self.path)
        parts = [p for p in parsed.path.strip("/").split("/") if p]
        if len(parts) >= 2:
            bucket = parts[0]
            key = "/".join(parts[1:])
            self.server.state_machine.delete_object(Bucket=bucket, Key=key)
            self.send_response(204)
            self.send_header("Content-Length", "0")
            self.send_header("x-amz-request-id", str(uuid.uuid4()))
            self.end_headers()
            return

        self._send_aws_error(400, "InvalidRequest", "Malformed S3 DELETE path")

    def do_POST(self) -> None:
        parsed = urllib.parse.urlparse(self.path)
        path = parsed.path

        # Control endpoints
        if path == "/_floci/reset":
            self.server.state_machine.reset()
            self._send_json(200, {"status": "reset_complete"})
            return

        if not self._check_auth_token_valid():
            return

        try:
            content_length = int(self.headers.get("Content-Length", 0))
            if content_length < 0:
                raise ValueError("Content-Length must be non-negative")
        except ValueError as e:
            self._send_aws_error(400, "InvalidParameterValue", f"Invalid Content-Length header: {e}")
            return

        raw_body = self.rfile.read(content_length) if content_length > 0 else b""
        content_type = self.headers.get("Content-Type", "")

        # Target header for modern SQS JSON protocol (e.g. X-Amz-Target: AmazonSQS.SendMessage)
        target_header = self.headers.get("X-Amz-Target", "")

        if "application/x-amz-json-1.0" in content_type or target_header.startswith("AmazonSQS."):
            action = target_header.split(".")[-1] if "." in target_header else ""
            try:
                decoded_body = raw_body.decode("utf-8") if raw_body else "{}"
                json_body = json.loads(decoded_body) if decoded_body else {}
            except (json.JSONDecodeError, UnicodeDecodeError) as e:
                self._send_json_error(
                    400,
                    "SerializationException",
                    f"Could not parse request body into valid JSON: {e}",
                )
                return

            if not action:
                action = json_body.get("Action", "")
            self._dispatch_json_action(action, json_body)
            return

        # Query protocol: application/x-www-form-urlencoded
        body_str = raw_body.decode("utf-8", errors="replace")
        form_params = {k: v[0] for k, v in urllib.parse.parse_qs(body_str).items()}
        query_params = {k: v[0] for k, v in urllib.parse.parse_qs(parsed.query).items()}
        params = {**query_params, **form_params}

        action = params.get("Action", "")
        if not action:
            self._send_aws_error(400, "MissingAction", "The request must contain the parameter Action.")
            return

        self._dispatch_query_action(action, params)

    # -------------------------------------------------------------------------
    # Protocol Dispatchers (AWS Query XML & JSON)
    # -------------------------------------------------------------------------

    def _dispatch_query_action(self, action: str, params: Dict[str, Any]) -> None:
        sm = self.server.state_machine
        req_id = str(uuid.uuid4())

        try:
            # === IAM Actions ===
            if action == "CreateAccessKey":
                user_name = params.get("UserName", "")
                access_key_id = params.get("AccessKeyId")
                secret_access_key = params.get("SecretAccessKey")
                res = sm.create_access_key(
                    UserName=user_name,
                    AccessKeyId=access_key_id,
                    SecretAccessKey=secret_access_key,
                )
                ak = res["AccessKey"]
                cdate = _format_iso8601(ak["CreateDate"])
                xml = (
                    f'<CreateAccessKeyResponse xmlns="{IAM_NAMESPACE}">\n'
                    f"  <CreateAccessKeyResult>\n"
                    f"    <AccessKey>\n"
                    f"      <UserName>{html.escape(ak['UserName'])}</UserName>\n"
                    f"      <AccessKeyId>{html.escape(ak['AccessKeyId'])}</AccessKeyId>\n"
                    f"      <Status>{html.escape(ak['Status'])}</Status>\n"
                    f"      <SecretAccessKey>{html.escape(ak['SecretAccessKey'])}</SecretAccessKey>\n"
                    f"      <CreateDate>{cdate}</CreateDate>\n"
                    f"    </AccessKey>\n"
                    f"  </CreateAccessKeyResult>\n"
                    f"  <ResponseMetadata>\n"
                    f"    <RequestId>{req_id}</RequestId>\n"
                    f"  </ResponseMetadata>\n"
                    f"</CreateAccessKeyResponse>"
                )
                self._send_xml(200, xml, req_id)
                if hasattr(self.server, "on_action_event") and callable(self.server.on_action_event):
                    try:
                        self.server.on_action_event("CreateAccessKey", {
                            "UserName": ak["UserName"],
                            "AccessKeyId": ak["AccessKeyId"],
                        })
                    except Exception as _cb_err:
                        logger.warning("Error in on_action_event CreateAccessKey: %s", _cb_err)

            elif action == "GetCallerIdentity":
                user_name = params.get("UserName", "dev-lead")
                xml = (
                    f'<GetCallerIdentityResponse xmlns="https://sts.amazonaws.com/doc/2011-06-15/">\n'
                    f"  <GetCallerIdentityResult>\n"
                    f"    <Arn>arn:aws:iam::{CONFIG.AWS_ACCOUNT_ID}:user/{html.escape(user_name)}</Arn>\n"
                    f"    <UserId>AIDA{hashlib.sha256(user_name.encode('utf-8')).hexdigest()[:16].upper()}</UserId>\n"
                    f"    <Account>{CONFIG.AWS_ACCOUNT_ID}</Account>\n"
                    f"  </GetCallerIdentityResult>\n"
                    f"  <ResponseMetadata>\n"
                    f"    <RequestId>{req_id}</RequestId>\n"
                    f"  </ResponseMetadata>\n"
                    f"</GetCallerIdentityResponse>"
                )
                self._send_xml(200, xml, req_id)
                if hasattr(self.server, "on_action_event") and callable(self.server.on_action_event):
                    try:
                        self.server.on_action_event("GetCallerIdentity", params)
                    except Exception as _cb_err:
                        logger.warning("Error in on_action_event GetCallerIdentity: %s", _cb_err)


            elif action == "UpdateAccessKey":
                user_name = params.get("UserName", "")
                access_key_id = params.get("AccessKeyId", "")
                status = params.get("Status", "")
                sm.update_access_key(UserName=user_name, AccessKeyId=access_key_id, Status=status)
                xml = (
                    f'<UpdateAccessKeyResponse xmlns="{IAM_NAMESPACE}">\n'
                    f"  <ResponseMetadata>\n"
                    f"    <RequestId>{req_id}</RequestId>\n"
                    f"  </ResponseMetadata>\n"
                    f"</UpdateAccessKeyResponse>"
                )
                self._send_xml(200, xml, req_id)


            elif action == "DeleteAccessKey":
                user_name = params.get("UserName", "")
                access_key_id = params.get("AccessKeyId", "")
                sm.delete_access_key(UserName=user_name, AccessKeyId=access_key_id)
                xml = (
                    f'<DeleteAccessKeyResponse xmlns="{IAM_NAMESPACE}">\n'
                    f"  <ResponseMetadata>\n"
                    f"    <RequestId>{req_id}</RequestId>\n"
                    f"  </ResponseMetadata>\n"
                    f"</DeleteAccessKeyResponse>"
                )
                self._send_xml(200, xml, req_id)


            elif action == "ListAccessKeys":
                user_name = params.get("UserName", "")
                res = sm.list_access_keys(UserName=user_name)
                members = []
                for k in res.get("AccessKeyMetadata", []):
                    cdate = _format_iso8601(k["CreateDate"])
                    members.append(
                        f"      <member>\n"
                        f"        <UserName>{html.escape(k['UserName'])}</UserName>\n"
                        f"        <AccessKeyId>{html.escape(k['AccessKeyId'])}</AccessKeyId>\n"
                        f"        <Status>{html.escape(k['Status'])}</Status>\n"
                        f"        <CreateDate>{cdate}</CreateDate>\n"
                        f"      </member>"
                    )
                members_str = "\n".join(members)
                xml = (
                    f'<ListAccessKeysResponse xmlns="{IAM_NAMESPACE}">\n'
                    f"  <ListAccessKeysResult>\n"
                    f"    <AccessKeyMetadata>\n"
                    f"{members_str}\n"
                    f"    </AccessKeyMetadata>\n"
                    f"    <IsTruncated>false</IsTruncated>\n"
                    f"  </ListAccessKeysResult>\n"
                    f"  <ResponseMetadata>\n"
                    f"    <RequestId>{req_id}</RequestId>\n"
                    f"  </ResponseMetadata>\n"
                    f"</ListAccessKeysResponse>"
                )
                self._send_xml(200, xml, req_id)


            elif action == "GetUser":
                user_name = params.get("UserName", "")
                res = sm.get_user(UserName=user_name)
                u = res["User"]
                cdate = _format_iso8601(u["CreateDate"])
                xml = (
                    f'<GetUserResponse xmlns="{IAM_NAMESPACE}">\n'
                    f"  <GetUserResult>\n"
                    f"    <User>\n"
                    f"      <Path>{html.escape(u['Path'])}</Path>\n"
                    f"      <UserName>{html.escape(u['UserName'])}</UserName>\n"
                    f"      <UserId>{html.escape(u['UserId'])}</UserId>\n"
                    f"      <Arn>{html.escape(u['Arn'])}</Arn>\n"
                    f"      <CreateDate>{cdate}</CreateDate>\n"
                    f"    </User>\n"
                    f"  </GetUserResult>\n"
                    f"  <ResponseMetadata>\n"
                    f"    <RequestId>{req_id}</RequestId>\n"
                    f"  </ResponseMetadata>\n"
                    f"</GetUserResponse>"
                )
                self._send_xml(200, xml, req_id)


            elif action == "GetAccessKeyLastUsed":
                access_key_id = params.get("AccessKeyId", "")
                res = sm.get_access_key_last_used(AccessKeyId=access_key_id)
                aklu = res["AccessKeyLastUsed"]
                date_tag = (
                    f"\n      <LastUsedDate>{_format_iso8601(aklu['LastUsedDate'])}</LastUsedDate>"
                    if "LastUsedDate" in aklu
                    else ""
                )
                xml = (
                    f'<GetAccessKeyLastUsedResponse xmlns="{IAM_NAMESPACE}">\n'
                    f"  <GetAccessKeyLastUsedResult>\n"
                    f"    <UserName>{html.escape(res['UserName'])}</UserName>\n"
                    f"    <AccessKeyLastUsed>\n"
                    f"      <ServiceName>{html.escape(aklu.get('ServiceName', 'N/A'))}</ServiceName>\n"
                    f"      <Region>{html.escape(aklu.get('Region', 'N/A'))}</Region>{date_tag}\n"
                    f"    </AccessKeyLastUsed>\n"
                    f"  </GetAccessKeyLastUsedResult>\n"
                    f"  <ResponseMetadata>\n"
                    f"    <RequestId>{req_id}</RequestId>\n"
                    f"  </ResponseMetadata>\n"
                    f"</GetAccessKeyLastUsedResponse>"
                )
                self._send_xml(200, xml, req_id)


            elif action == "CreateUser":
                user_name = params.get("UserName", "")
                path = params.get("Path", "/")
                res = sm.create_user(UserName=user_name, Path=path)
                u = res["User"]
                cdate = _format_iso8601(u["CreateDate"])
                xml = (
                    f'<CreateUserResponse xmlns="{IAM_NAMESPACE}">\n'
                    f"  <CreateUserResult>\n"
                    f"    <User>\n"
                    f"      <Path>{html.escape(u['Path'])}</Path>\n"
                    f"      <UserName>{html.escape(u['UserName'])}</UserName>\n"
                    f"      <UserId>{html.escape(u['UserId'])}</UserId>\n"
                    f"      <Arn>{html.escape(u['Arn'])}</Arn>\n"
                    f"      <CreateDate>{cdate}</CreateDate>\n"
                    f"    </User>\n"
                    f"  </CreateUserResult>\n"
                    f"  <ResponseMetadata>\n"
                    f"    <RequestId>{req_id}</RequestId>\n"
                    f"  </ResponseMetadata>\n"
                    f"</CreateUserResponse>"
                )
                self._send_xml(200, xml, req_id)


            # === SQS Actions ===
            elif action == "CreateQueue":
                queue_name = params.get("QueueName", "")
                # Extract Attributes
                attrs = {}
                for k, v in params.items():
                    if k.startswith("Attribute.") and ".Name" in k:
                        idx = k.split(".")[1]
                        val_key = f"Attribute.{idx}.Value"
                        attrs[v] = params.get(val_key, "")
                res = sm.create_queue(QueueName=queue_name, Attributes=attrs)
                xml = (
                    f'<CreateQueueResponse xmlns="{SQS_NAMESPACE}">\n'
                    f"  <CreateQueueResult>\n"
                    f"    <QueueUrl>{html.escape(res['QueueUrl'])}</QueueUrl>\n"
                    f"  </CreateQueueResult>\n"
                    f"  <ResponseMetadata>\n"
                    f"    <RequestId>{req_id}</RequestId>\n"
                    f"  </ResponseMetadata>\n"
                    f"</CreateQueueResponse>"
                )
                self._send_xml(200, xml, req_id)


            elif action == "GetQueueUrl":
                queue_name = params.get("QueueName", "")
                res = sm.get_queue_url(QueueName=queue_name)
                xml = (
                    f'<GetQueueUrlResponse xmlns="{SQS_NAMESPACE}">\n'
                    f"  <GetQueueUrlResult>\n"
                    f"    <QueueUrl>{html.escape(res['QueueUrl'])}</QueueUrl>\n"
                    f"  </GetQueueUrlResult>\n"
                    f"  <ResponseMetadata>\n"
                    f"    <RequestId>{req_id}</RequestId>\n"
                    f"  </ResponseMetadata>\n"
                    f"</GetQueueUrlResponse>"
                )
                self._send_xml(200, xml, req_id)


            elif action == "SendMessage":
                queue_url = params.get("QueueUrl", "")
                body = params.get("MessageBody", "")
                group_id = params.get("MessageGroupId")
                dedup_id = params.get("MessageDeduplicationId")
                res = sm.send_message(
                    QueueUrl=queue_url,
                    MessageBody=body,
                    MessageGroupId=group_id,
                    MessageDeduplicationId=dedup_id,
                )
                xml = (
                    f'<SendMessageResponse xmlns="{SQS_NAMESPACE}">\n'
                    f"  <SendMessageResult>\n"
                    f"    <MD5OfMessageBody>{html.escape(res['MD5OfMessageBody'])}</MD5OfMessageBody>\n"
                    f"    <MessageId>{html.escape(res['MessageId'])}</MessageId>\n"
                    f"    <SequenceNumber>{html.escape(res['SequenceNumber'])}</SequenceNumber>\n"
                    f"  </SendMessageResult>\n"
                    f"  <ResponseMetadata>\n"
                    f"    <RequestId>{req_id}</RequestId>\n"
                    f"  </ResponseMetadata>\n"
                    f"</SendMessageResponse>"
                )
                self._send_xml(200, xml, req_id)


            elif action == "ReceiveMessage":
                queue_url = params.get("QueueUrl", "")
                try:
                    max_msgs = int(params.get("MaxNumberOfMessages", 1))
                    vis_timeout = int(params.get("VisibilityTimeout", 30))
                except ValueError as e:
                    self._send_aws_error(
                        400,
                        "InvalidParameterValue",
                        f"Invalid numeric parameter: {e}",
                        namespace=SQS_NAMESPACE,
                        request_id=req_id,
                    )
                    return
                res = sm.receive_message(
                    QueueUrl=queue_url,
                    MaxNumberOfMessages=max_msgs,
                    VisibilityTimeout=vis_timeout,
                )
                msgs = res.get("Messages", [])
                if not msgs:
                    xml = (
                        f'<ReceiveMessageResponse xmlns="{SQS_NAMESPACE}">\n'
                        f"  <ReceiveMessageResult/>\n"
                        f"  <ResponseMetadata>\n"
                        f"    <RequestId>{req_id}</RequestId>\n"
                        f"  </ResponseMetadata>\n"
                        f"</ReceiveMessageResponse>"
                    )
                else:
                    msg_xml = []
                    for m in msgs:
                        msg_xml.append(
                            f"    <Message>\n"
                            f"      <MessageId>{html.escape(m['MessageId'])}</MessageId>\n"
                            f"      <ReceiptHandle>{html.escape(m['ReceiptHandle'])}</ReceiptHandle>\n"
                            f"      <MD5OfBody>{html.escape(m['MD5OfBody'])}</MD5OfBody>\n"
                            f"      <Body>{html.escape(m['Body'])}</Body>\n"
                            f"    </Message>"
                        )
                    xml = (
                        f'<ReceiveMessageResponse xmlns="{SQS_NAMESPACE}">\n'
                        f"  <ReceiveMessageResult>\n"
                        f"{chr(10).join(msg_xml)}\n"
                        f"  </ReceiveMessageResult>\n"
                        f"  <ResponseMetadata>\n"
                        f"    <RequestId>{req_id}</RequestId>\n"
                        f"  </ResponseMetadata>\n"
                        f"</ReceiveMessageResponse>"
                    )
                self._send_xml(200, xml, req_id)


            elif action == "DeleteMessage":
                queue_url = params.get("QueueUrl", "")
                receipt_handle = params.get("ReceiptHandle", "")
                sm.delete_message(QueueUrl=queue_url, ReceiptHandle=receipt_handle)
                xml = (
                    f'<DeleteMessageResponse xmlns="{SQS_NAMESPACE}">\n'
                    f"  <ResponseMetadata>\n"
                    f"    <RequestId>{req_id}</RequestId>\n"
                    f"  </ResponseMetadata>\n"
                    f"</DeleteMessageResponse>"
                )
                self._send_xml(200, xml, req_id)


            elif action == "GetQueueAttributes":
                queue_url = params.get("QueueUrl", "")
                res = sm.get_queue_attributes(QueueUrl=queue_url)
                attrs_xml = []
                for k, v in res.get("Attributes", {}).items():
                    attrs_xml.append(
                        f"    <Attribute>\n"
                        f"      <Name>{html.escape(k)}</Name>\n"
                        f"      <Value>{html.escape(str(v))}</Value>\n"
                        f"    </Attribute>"
                    )
                xml = (
                    f'<GetQueueAttributesResponse xmlns="{SQS_NAMESPACE}">\n'
                    f"  <GetQueueAttributesResult>\n"
                    f"{chr(10).join(attrs_xml)}\n"
                    f"  </GetQueueAttributesResult>\n"
                    f"  <ResponseMetadata>\n"
                    f"    <RequestId>{req_id}</RequestId>\n"
                    f"  </ResponseMetadata>\n"
                    f"</GetQueueAttributesResponse>"
                )
                self._send_xml(200, xml, req_id)


            # === EC2 Actions ===
            elif action == "CreateVpc":
                cidr = params.get("CidrBlock", "10.0.0.0/16")
                tag_specs = _parse_tag_specifications(params)
                res = sm.create_vpc(CidrBlock=cidr, TagSpecifications=tag_specs)
                vpc = res["Vpc"]
                tag_xml = _format_tags_xml(vpc.get("Tags", []), indent="    ")
                vid = html.escape(vpc["VpcId"])
                vst = html.escape(vpc["State"])
                vcd = html.escape(vpc["CidrBlock"])
                xml = (
                    f'<CreateVpcResponse xmlns="{EC2_NAMESPACE}">\n'
                    f"  <requestId>{req_id}</requestId>\n"
                    f"  <vpc>\n"
                    f"    <vpcId>{vid}</vpcId>\n"
                    f"    <state>{vst}</state>\n"
                    f"    <cidrBlock>{vcd}</cidrBlock>\n"
                    f"    <isDefault>false</isDefault>\n"
                    f"{tag_xml}\n"
                    f"  </vpc>\n"
                    f"</CreateVpcResponse>"
                )
                self._send_xml(200, xml, req_id)


            elif action == "DescribeVpcs":
                res = sm.describe_vpcs()
                vpcs_xml = []
                for v in res.get("Vpcs", []):
                    tag_xml = _format_tags_xml(v.get("Tags", []), indent="        ")
                    vid = html.escape(v["VpcId"])
                    vst = html.escape(v["State"])
                    vcd = html.escape(v["CidrBlock"])
                    vpcs_xml.append(
                        f"    <item>\n"
                        f"      <vpcId>{vid}</vpcId>\n"
                        f"      <state>{vst}</state>\n"
                        f"      <cidrBlock>{vcd}</cidrBlock>\n"
                        f"      <isDefault>false</isDefault>\n"
                        f"{tag_xml}\n"
                        f"    </item>"
                    )
                xml = (
                    f'<DescribeVpcsResponse xmlns="{EC2_NAMESPACE}">\n'
                    f"  <requestId>{req_id}</requestId>\n"
                    f"  <vpcSet>\n"
                    f"{chr(10).join(vpcs_xml)}\n"
                    f"  </vpcSet>\n"
                    f"</DescribeVpcsResponse>"
                )
                self._send_xml(200, xml, req_id)


            elif action == "CreateSubnet":
                vpc_id = params.get("VpcId", "")
                cidr = params.get("CidrBlock", "")
                az = params.get("AvailabilityZone", "us-east-1a")
                tag_specs = _parse_tag_specifications(params)
                res = sm.create_subnet(
                    VpcId=vpc_id,
                    CidrBlock=cidr,
                    AvailabilityZone=az,
                    TagSpecifications=tag_specs,
                )
                subnet = res["Subnet"]
                s_xml = _format_subnet_xml(subnet, indent="    ")
                xml = (
                    f'<CreateSubnetResponse xmlns="{EC2_NAMESPACE}">\n'
                    f"  <requestId>{req_id}</requestId>\n"
                    f"  <subnet>\n"
                    f"{s_xml}\n"
                    f"  </subnet>\n"
                    f"</CreateSubnetResponse>"
                )
                self._send_xml(200, xml, req_id)


            elif action == "DescribeSubnets":
                subnet_ids = [
                    v for k, v in sorted(params.items())
                    if k.startswith("SubnetId.") or k == "SubnetId"
                ] or None
                res = sm.describe_subnets(SubnetIds=subnet_ids)
                subnets_xml = []
                for s in res.get("Subnets", []):
                    s_xml = _format_subnet_xml(s, indent="      ")
                    subnets_xml.append(f"    <item>\n{s_xml}\n    </item>")
                xml = (
                    f'<DescribeSubnetsResponse xmlns="{EC2_NAMESPACE}">\n'
                    f"  <requestId>{req_id}</requestId>\n"
                    f"  <subnetSet>\n"
                    f"{chr(10).join(subnets_xml)}\n"
                    f"  </subnetSet>\n"
                    f"</DescribeSubnetsResponse>"
                )
                self._send_xml(200, xml, req_id)


            elif action == "CreateSecurityGroup":
                group_name = params.get("GroupName", "")
                desc = params.get("GroupDescription", params.get("Description", ""))
                vpc_id = params.get("VpcId", "")
                tag_specs = _parse_tag_specifications(params)
                res = sm.create_security_group(
                    GroupName=group_name,
                    Description=desc,
                    VpcId=vpc_id,
                    TagSpecifications=tag_specs,
                )
                gid = res["GroupId"]
                arn = f"arn:aws:ec2:us-east-1:123456789012:security-group/{gid}"
                xml = (
                    f'<CreateSecurityGroupResponse xmlns="{EC2_NAMESPACE}">\n'
                    f"  <requestId>{req_id}</requestId>\n"
                    f"  <return>true</return>\n"
                    f"  <groupId>{html.escape(gid)}</groupId>\n"
                    f"  <securityGroupArn>{arn}</securityGroupArn>\n"
                    f"</CreateSecurityGroupResponse>"
                )
                self._send_xml(200, xml, req_id)


            elif action == "DescribeSecurityGroups":
                group_ids = [
                    v for k, v in sorted(params.items())
                    if k.startswith("GroupId.") or k == "GroupId"
                ] or None
                res = sm.describe_security_groups(GroupIds=group_ids)
                sgs_xml = []
                for g in res.get("SecurityGroups", []):
                    g_xml = _format_security_group_xml(g, indent="      ")
                    sgs_xml.append(f"    <item>\n{g_xml}\n    </item>")
                xml = (
                    f'<DescribeSecurityGroupsResponse xmlns="{EC2_NAMESPACE}">\n'
                    f"  <requestId>{req_id}</requestId>\n"
                    f"  <securityGroupInfo>\n"
                    f"{chr(10).join(sgs_xml)}\n"
                    f"  </securityGroupInfo>\n"
                    f"</DescribeSecurityGroupsResponse>"
                )
                self._send_xml(200, xml, req_id)


            else:
                self._send_aws_error(400, "InvalidAction", f"The action {action} is not delivered by LocalFlociServer.")

        except ClientError as e:
            code = e.response.get("Error", {}).get("Code", "UnknownError")
            msg = e.response.get("Error", {}).get("Message", str(e))
            status_code = e.response.get("ResponseMetadata", {}).get("HTTPStatusCode", 400)
            ns = (
                SQS_NAMESPACE
                if action in ("CreateQueue", "SendMessage", "ReceiveMessage", "DeleteMessage", "GetQueueAttributes", "GetQueueUrl")
                else (EC2_NAMESPACE if "Vpc" in action or "Subnet" in action or "SecurityGroup" in action else IAM_NAMESPACE)
            )
            self._send_aws_error(status_code, code, msg, namespace=ns, request_id=req_id)
        except Exception as e:
            logger.exception("Unexpected error handling query action %s", action)
            ns = (
                SQS_NAMESPACE
                if action in ("CreateQueue", "SendMessage", "ReceiveMessage", "DeleteMessage", "GetQueueAttributes", "GetQueueUrl")
                else (EC2_NAMESPACE if "Vpc" in action or "Subnet" in action or "SecurityGroup" in action else IAM_NAMESPACE)
            )
            self._send_aws_error(500, "InternalError", f"Internal processing error: {e}", namespace=ns, request_id=req_id)

    def _dispatch_json_action(self, action: str, body: Dict[str, Any]) -> None:
        sm = self.server.state_machine

        try:
            if action == "CreateQueue":
                res = sm.create_queue(
                    QueueName=body.get("QueueName", ""),
                    Attributes=body.get("Attributes"),
                )
                self._send_json(200, {"QueueUrl": res["QueueUrl"]})

            elif action == "GetQueueUrl":
                queue_name = body.get("QueueName", "")
                res = sm.get_queue_url(QueueName=queue_name)
                self._send_json(200, {"QueueUrl": res["QueueUrl"]})

            elif action == "SendMessage":
                res = sm.send_message(
                    QueueUrl=body.get("QueueUrl", ""),
                    MessageBody=body.get("MessageBody", ""),
                    MessageGroupId=body.get("MessageGroupId"),
                    MessageDeduplicationId=body.get("MessageDeduplicationId"),
                    MessageAttributes=body.get("MessageAttributes"),
                )
                self._send_json(
                    200,
                    {
                        "MD5OfMessageBody": res["MD5OfMessageBody"],
                        "MessageId": res["MessageId"],
                        "SequenceNumber": res["SequenceNumber"],
                    },
                )

            elif action == "ReceiveMessage":
                try:
                    max_msgs = int(body.get("MaxNumberOfMessages", 1))
                    vis_timeout = int(body.get("VisibilityTimeout", 30))
                except (ValueError, TypeError) as e:
                    self._send_json_error(
                        400,
                        "InvalidParameterValue",
                        f"Value for parameter is invalid: {e}",
                    )
                    return
                res = sm.receive_message(
                    QueueUrl=body.get("QueueUrl", ""),
                    MaxNumberOfMessages=max_msgs,
                    VisibilityTimeout=vis_timeout,
                )
                self._send_json(200, {"Messages": res.get("Messages", [])})

            elif action == "DeleteMessage":
                sm.delete_message(
                    QueueUrl=body.get("QueueUrl", ""),
                    ReceiptHandle=body.get("ReceiptHandle", ""),
                )
                self._send_json(200, {})

            elif action == "GetQueueAttributes":
                res = sm.get_queue_attributes(
                    QueueUrl=body.get("QueueUrl", ""),
                    AttributeNames=body.get("AttributeNames"),
                )
                self._send_json(200, {"Attributes": res["Attributes"]})

            else:
                self._send_json_error(400, "InvalidAction", f"Unhandled SQS JSON action: {action}")

        except ClientError as e:
            code = e.response.get("Error", {}).get("Code", "UnknownError")
            msg = e.response.get("Error", {}).get("Message", str(e))
            status_code = e.response.get("ResponseMetadata", {}).get("HTTPStatusCode", 400)
            self._send_json_error(status_code, code, msg)
        except Exception as e:
            self._send_json_error(500, "InternalError", str(e))


class LocalFlociHTTPServer(ThreadingHTTPServer):
    """Thread-safe HTTP server with reusable addresses and state machine binding."""

    allow_reuse_address = True
    daemon_threads = True

    def __init__(
        self,
        server_address: Tuple[str, int],
        state_machine: Optional[LocalAWSStateMachine] = None,
        on_action_event: Optional[Any] = None,
    ):
        super().__init__(server_address, FlociRequestHandler)
        self.state_machine = state_machine or get_state_machine()
        self.on_action_event = on_action_event


# =============================================================================
# Server Lifecycle Management
# =============================================================================

_ACTIVE_SERVER: Optional[LocalFlociHTTPServer] = None
_SERVER_THREAD: Optional[threading.Thread] = None
_SERVER_LOCK = threading.Lock()


def is_floci_server_running(host: str = "127.0.0.1", port: int = 4566, timeout: float = 0.2) -> bool:
    """Checks whether the Floci server port is actively listening."""
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True
    except (socket.timeout, ConnectionRefusedError, OSError):
        return False


def start_floci_server(
    host: str = "127.0.0.1",
    port: int = 4566,
    state_machine: Optional[LocalAWSStateMachine] = None,
    timeout: float = 3.0,
    on_action_event: Optional[Any] = None,
) -> Tuple[LocalFlociHTTPServer, threading.Thread]:
    """Starts the embedded LocalFlociServer in a background daemon thread."""
    global _ACTIVE_SERVER, _SERVER_THREAD

    with _SERVER_LOCK:
        if _ACTIVE_SERVER is not None and is_floci_server_running(host, port):
            if state_machine is not None:
                _ACTIVE_SERVER.state_machine = state_machine
            if on_action_event is not None:
                _ACTIVE_SERVER.on_action_event = on_action_event
            return _ACTIVE_SERVER, _SERVER_THREAD  # type: ignore

        server = LocalFlociHTTPServer((host, port), state_machine=state_machine, on_action_event=on_action_event)
        thread = threading.Thread(
            target=server.serve_forever, daemon=True, name=f"FlociServer-{port}"
        )
        thread.start()

        # Wait until port accepts connections
        start_time = time.time()
        while time.time() - start_time < timeout:
            if is_floci_server_running(host, port, timeout=0.05):
                _ACTIVE_SERVER = server
                _SERVER_THREAD = thread
                return server, thread
            time.sleep(0.05)

        # Timeout reached
        server.shutdown()
        server.server_close()
        raise TimeoutError(f"Floci server failed to bind to {host}:{port} within {timeout}s")


def stop_floci_server(
    timeout: float = 3.0,
    host: str = "127.0.0.1",
    port: int = 4566,
) -> bool:
    """Stops the active LocalFlociServer and synchronously waits for OS socket release."""
    global _ACTIVE_SERVER, _SERVER_THREAD

    with _SERVER_LOCK:
        target_host = host
        target_port = port
        if _ACTIVE_SERVER is not None:
            try:
                target_host, target_port = _ACTIVE_SERVER.server_address
            except Exception:
                pass
            try:
                _ACTIVE_SERVER.shutdown()
                _ACTIVE_SERVER.server_close()
                if _SERVER_THREAD and _SERVER_THREAD.is_alive():
                    _SERVER_THREAD.join(timeout=timeout)
            except Exception as e:
                logger.warning("Error stopping floci server: %s", e)
            finally:
                _ACTIVE_SERVER = None
                _SERVER_THREAD = None

        # Synchronously poll until the operating system has released the socket port
        deadline = time.time() + timeout
        while time.time() < deadline:
            if not is_floci_server_running(target_host, target_port, timeout=0.05):
                break
            time.sleep(0.05)

        return not is_floci_server_running(target_host, target_port)


@contextmanager
def floci_server_scope(
    host: str = "127.0.0.1",
    port: int = 4566,
    state_machine: Optional[LocalAWSStateMachine] = None,
):
    """Context manager guaranteeing server teardown upon block exit."""
    server, thread = start_floci_server(host=host, port=port, state_machine=state_machine)
    try:
        yield server
    finally:
        stop_floci_server(host=host, port=port)


if __name__ == "__main__":
    import time
    server, thread = start_floci_server("127.0.0.1", 4566)
    print("=" * 72)
    print("  AEGISOS FLOCI AWS CLOUD EMULATION SERVER")
    print("  Listening on http://127.0.0.1:4566 (IAM, S3, SQS, EC2)")
    print("  Wire-compatible with AWS CLI v2 and Boto3 SDK")
    print("  Press Ctrl+C to terminate.")
    print("=" * 72)
    try:
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        print("\nStopping Floci server...")
        stop_floci_server()
        print("Floci server shut down cleanly.")
