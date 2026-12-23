"""Exact, low-level S3 operations for the M3.1 archive storage gate."""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from typing import Protocol, cast

import botocore.session  # type: ignore[import-untyped]
from botocore.config import Config  # type: ignore[import-untyped]

MAX_LIST_PAGES = 10_000
LIST_PAGE_SIZE = 1_000
REQUIRED_S3_OPERATIONS = {
    "AbortMultipartUpload",
    "CreateMultipartUpload",
    "DeleteObject",
    "GetBucketVersioning",
    "GetObject",
    "ListMultipartUploads",
    "ListObjectsV2",
    "ListObjectVersions",
    "PutObject",
}


class ArchiveQualificationError(RuntimeError):
    """Raised when a storage response violates the M3.1 contract."""


class S3Client(Protocol):
    """The exact low-level client surface used by the qualification."""

    def get_bucket_versioning(self, **kwargs: object) -> dict[str, object]: ...

    def list_objects_v2(self, **kwargs: object) -> dict[str, object]: ...

    def list_object_versions(self, **kwargs: object) -> dict[str, object]: ...

    def list_multipart_uploads(self, **kwargs: object) -> dict[str, object]: ...

    def put_object(self, **kwargs: object) -> dict[str, object]: ...

    def get_object(self, **kwargs: object) -> dict[str, object]: ...

    def delete_object(self, **kwargs: object) -> dict[str, object]: ...

    def abort_multipart_upload(self, **kwargs: object) -> dict[str, object]: ...

    def create_multipart_upload(self, **kwargs: object) -> dict[str, object]: ...


@dataclass(frozen=True, slots=True)
class VersionEntry:
    kind: str
    key: str
    version_id: str


@dataclass(frozen=True, slots=True)
class VersionListing:
    entries: tuple[VersionEntry, ...]
    pages: int
    continuation_pairs: tuple[tuple[str, str], ...]


@dataclass(frozen=True, slots=True)
class MultipartUpload:
    key: str
    upload_id: str


@dataclass(frozen=True, slots=True)
class MultipartListing:
    uploads: tuple[MultipartUpload, ...]
    pages: int


@dataclass(frozen=True, slots=True)
class AcceptanceEvidence:
    buckets_versioned: bool
    credential_isolation: bool
    exact_version_read: bool
    delete_marker: bool
    forced_pagination: bool
    empty_archive_baseline: bool
    cleanup_complete: bool


def create_client(
    *, access_key_id: str, secret_access_key: str, region: str, endpoint_url: str
) -> S3Client:
    """Create a path-style SigV4 client without ambient credential discovery."""
    if not access_key_id or not secret_access_key:
        raise ArchiveQualificationError("Spaces credentials are missing")
    session = botocore.session.get_session()
    client = session.create_client(
        "s3",
        aws_access_key_id=access_key_id,
        aws_secret_access_key=secret_access_key,
        region_name=region,
        endpoint_url=endpoint_url,
        config=Config(
            signature_version="s3v4",
            retries={"max_attempts": 3, "mode": "standard"},
            s3={"addressing_style": "path"},
        ),
    )
    missing_operations = REQUIRED_S3_OPERATIONS - set(client.meta.service_model.operation_names)
    if missing_operations:
        raise ArchiveQualificationError("the locked S3 client lacks required operations")
    return cast(S3Client, client)


def assert_versioning_enabled(client: S3Client, *, bucket: str) -> None:
    response = client.get_bucket_versioning(Bucket=bucket)
    if response.get("Status") != "Enabled":
        raise ArchiveQualificationError("bucket versioning is not enabled")


def list_current_objects(
    client: S3Client, *, bucket: str, prefix: str, maximum_entries: int | None = None
) -> tuple[str, ...]:
    keys: list[str] = []
    continuation_token: str | None = None
    seen_tokens: set[str] = set()
    for _ in range(MAX_LIST_PAGES):
        request: dict[str, object] = {
            "Bucket": bucket,
            "Prefix": prefix,
            "MaxKeys": LIST_PAGE_SIZE,
        }
        if continuation_token is not None:
            request["ContinuationToken"] = continuation_token
        response = client.list_objects_v2(**request)
        for item in _mapping_list(response, "Contents"):
            key = _required_string(item, "Key")
            _require_prefix(key, prefix)
            keys.append(key)
            if maximum_entries is not None and len(keys) > maximum_entries:
                raise ArchiveQualificationError("object listing exceeded its entry bound")
        if not _is_truncated(response):
            return tuple(keys)
        continuation_token = _required_string(response, "NextContinuationToken")
        if continuation_token in seen_tokens:
            raise ArchiveQualificationError("object listing repeated a continuation token")
        seen_tokens.add(continuation_token)
    raise ArchiveQualificationError("object listing exceeded its page bound")


def list_versions(
    client: S3Client,
    *,
    bucket: str,
    prefix: str,
    max_keys: int = LIST_PAGE_SIZE,
    maximum_entries: int | None = None,
) -> VersionListing:
    entries: list[VersionEntry] = []
    continuations: list[tuple[str, str]] = []
    key_marker: str | None = None
    version_marker: str | None = None
    seen_markers: set[tuple[str, str]] = set()
    for page_index in range(1, MAX_LIST_PAGES + 1):
        request: dict[str, object] = {
            "Bucket": bucket,
            "Prefix": prefix,
            "MaxKeys": max_keys,
        }
        if key_marker is not None and version_marker is not None:
            request["KeyMarker"] = key_marker
            request["VersionIdMarker"] = version_marker
        response = client.list_object_versions(**request)
        for kind, response_key in (("version", "Versions"), ("delete-marker", "DeleteMarkers")):
            for item in _mapping_list(response, response_key):
                key = _required_string(item, "Key")
                _require_prefix(key, prefix)
                entries.append(
                    VersionEntry(
                        kind=kind,
                        key=key,
                        version_id=_required_string(item, "VersionId"),
                    )
                )
                if maximum_entries is not None and len(entries) > maximum_entries:
                    raise ArchiveQualificationError("version listing exceeded its entry bound")
        if not _is_truncated(response):
            return VersionListing(tuple(entries), page_index, tuple(continuations))
        key_marker = _required_string(response, "NextKeyMarker")
        version_marker = _required_string(response, "NextVersionIdMarker")
        marker_pair = (key_marker, version_marker)
        if marker_pair in seen_markers:
            raise ArchiveQualificationError("version listing repeated continuation markers")
        seen_markers.add(marker_pair)
        continuations.append(marker_pair)
    raise ArchiveQualificationError("version listing exceeded its page bound")


def list_multipart_uploads(
    client: S3Client, *, bucket: str, prefix: str, maximum_entries: int | None = None
) -> MultipartListing:
    uploads: list[MultipartUpload] = []
    key_marker: str | None = None
    upload_marker: str | None = None
    seen_markers: set[tuple[str, str]] = set()
    for page_index in range(1, MAX_LIST_PAGES + 1):
        request: dict[str, object] = {
            "Bucket": bucket,
            "Prefix": prefix,
            "MaxUploads": LIST_PAGE_SIZE,
        }
        if key_marker is not None and upload_marker is not None:
            request["KeyMarker"] = key_marker
            request["UploadIdMarker"] = upload_marker
        response = client.list_multipart_uploads(**request)
        for item in _mapping_list(response, "Uploads"):
            key = _required_string(item, "Key")
            _require_prefix(key, prefix)
            uploads.append(MultipartUpload(key=key, upload_id=_required_string(item, "UploadId")))
            if maximum_entries is not None and len(uploads) > maximum_entries:
                raise ArchiveQualificationError("multipart listing exceeded its entry bound")
        if not _is_truncated(response):
            return MultipartListing(tuple(uploads), page_index)
        key_marker = _required_string(response, "NextKeyMarker")
        upload_marker = _required_string(response, "NextUploadIdMarker")
        marker_pair = (key_marker, upload_marker)
        if marker_pair in seen_markers:
            raise ArchiveQualificationError("multipart listing repeated continuation markers")
        seen_markers.add(marker_pair)
    raise ArchiveQualificationError("multipart listing exceeded its page bound")


def assert_storage_empty(client: S3Client, *, bucket: str, prefix: str = "") -> None:
    """Prove all three relevant S3 accounting views are empty."""
    assert_versioning_enabled(client, bucket=bucket)
    if list_current_objects(client, bucket=bucket, prefix=prefix):
        raise ArchiveQualificationError("current objects exist inside the required empty boundary")
    if list_versions(client, bucket=bucket, prefix=prefix).entries:
        raise ArchiveQualificationError("versions or delete markers exist inside the boundary")
    if list_multipart_uploads(client, bucket=bucket, prefix=prefix).uploads:
        raise ArchiveQualificationError("multipart uploads exist inside the boundary")


def _mapping_list(response: Mapping[str, object], key: str) -> tuple[Mapping[str, object], ...]:
    value = response.get(key, [])
    if not isinstance(value, list) or not all(isinstance(item, Mapping) for item in value):
        raise ArchiveQualificationError(f"{key} is not a valid response list")
    return tuple(cast(Mapping[str, object], item) for item in value)


def _required_string(response: Mapping[str, object], key: str) -> str:
    value = response.get(key)
    if not isinstance(value, str) or not value:
        raise ArchiveQualificationError(f"{key} is missing from the S3 response")
    return value


def _is_truncated(response: Mapping[str, object]) -> bool:
    if "IsTruncated" not in response:
        raise ArchiveQualificationError("IsTruncated is missing from the S3 response")
    value = response["IsTruncated"]
    if not isinstance(value, bool):
        raise ArchiveQualificationError("IsTruncated is not boolean")
    return value


def _require_prefix(key: str, prefix: str) -> None:
    if not key.startswith(prefix):
        raise ArchiveQualificationError("S3 listing escaped the requested prefix")
