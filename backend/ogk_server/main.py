from __future__ import annotations

import asyncio
import json
import secrets
import uuid
from contextlib import asynccontextmanager, suppress
from datetime import timedelta
from typing import Annotated, Any
from urllib.parse import urlparse

from fastapi import (
    Cookie,
    Depends,
    FastAPI,
    Header,
    HTTPException,
    Query,
    Request,
    Response,
    WebSocket,
    WebSocketDisconnect,
    status,
)
from fastapi.middleware.cors import CORSMiddleware
from sqlalchemy.orm import Session

from ogk_server.config import ServerSettings, get_server_settings
from ogk_server.database import DatabaseManager
from ogk_server.models import (
    ActivityEventModel,
    AuditLogModel,
    ChildProfileModel,
    ChildRequestModel,
    Device,
    DeviceAppRule,
    DeviceRefreshToken,
    DeviceWebCategory,
    EnrollmentCode,
    ParentSessionModel,
    ParentUser,
    RemoteCommandModel,
    RevokedDeviceModel,
    TaskRewardModel,
)
from ogk_server.rate_limit import IpRateLimiter, extract_client_ip
from ogk_server.security import (
    build_totp_uri,
    create_access_token,
    decode_access_token,
    decrypt_server_field,
    encrypt_server_field,
    ensure_utc,
    extract_bearer_token,
    generate_enrollment_code,
    generate_totp_secret,
    hash_device_secret,
    hash_opaque_token,
    hash_password,
    needs_password_rehash,
    validate_password_policy,
    verify_dummy_password,
    verify_password,
    verify_totp,
)
from ogk_server.seed import seed_device_defaults, seed_initial_data
from ogk_server.services import (
    _format_last_seen,
    apply_remote_command_to_device,
    build_policy_bundle,
    build_state_snapshot,
    build_weekly_usage_and_reports,
    compute_effective_agent_online,
    default_benchmark_dataset_config,
    ensure_device_child_profile,
    get_device_or_404,
    get_owned_child_or_404,
    get_owned_device_or_404,
    ingest_telemetry_batch,
    is_device_paired,
    is_device_revoked,
    load_benchmark_dataset_config,
    load_custom_age_profiles,
    load_domain_catalog_overrides,
    purge_expired_server_records,
    record_audit_log,
    reevaluate_device_quota_lock,
    resolve_device_age_profiles,
    resolve_device_hmac_key,
    resolve_effective_limits,
    save_benchmark_dataset_config,
    save_domain_catalog_overrides,
    serialize_apps,
    serialize_audit_logs,
    serialize_web_categories,
    sync_discovered_apps_for_device,
    wipe_child_and_devices_data,
)
from ogk_server.ws_hub import WebSocketHub
from ogk_agent.dns_proxy import (
    DNS_TYPE_A,
    DNS_TYPE_AAAA,
    DNS_TYPE_CNAME,
    DnsPolicyConfig,
    LocalDnsProxyServer,
)
from ogk_shared.binary_hash import normalize_sha256_list
from ogk_shared.domain_catalog import (
    AGE_TIER_WEB_DEFAULTS,
    DOMAIN_CATEGORY_LOOKUP,
    DOMAIN_CLASSIFICATION_TABLE,
    LEGACY_WEB_CATEGORY_MAP,
    WEB_CATEGORIES_6,
    WEB_CATEGORY_BY_ID,
    extract_domain_override_maps,
    get_default_web_categories_for_age,
    normalize_domain,
    resolve_domain_catalog_entries,
)
from ogk_shared.safety_policy import (
    is_protected_app_rule,
    is_protected_web_category,
)
from ogk_shared.schemas import (
    AcknowledgeConsentBody,
    AgeTierId,
    AgentReportSyncSchema,
    AppRuleSchema,
    AuditLogEntrySchema,
    BatchSyncRequest,
    BatchSyncResponse,
    BenchmarkDatasetConfigSchema,
    ChildProfileSchema,
    ChildRequestSchema,
    CommandAckBody,
    CompleteTaskRewardBody,
    CreateChildProfileBody,
    CreateTaskRewardBody,
    DeleteChildProfileResponse,
    DnsTestRequest,
    DomainCatalogRuleOverrideSchema,
    EnrollmentCodeCreateRequest,
    EnrollmentCodeCreateResponse,
    EnrollmentCodeStatusResponse,
    EnrollmentPairRequest,
    EnrollmentPairResponse,
    HeartbeatRequest,
    HeartbeatResponse,
    OgkStateSnapshotSchema,
    ParentChangePasswordBody,
    ParentDeviceListItemSchema,
    ParentLoginRequest,
    ParentLoginResponse,
    ParentProfileResponse,
    ParentTotpLoginRequest,
    PendingCommandSchema,
    PolicyBundleSchema,
    RemoteCommandNoticeSchema,
    ResolveChildRequestBody,
    ReviewTaskRewardBody,
    SendRemoteCommandBody,
    SubmitChildRequestBody,
    TaskRewardSchema,
    ToggleAppRequest,
    ToggleSafeSearchRequest,
    ToggleSafeSearchResponse,
    TokenRefreshRequest,
    TokenRefreshResponse,
    TotpCodeBody,
    TotpDisableBody,
    TotpSetupResponse,
    UpdateAgeProfileBody,
    UpdateBenchmarkDatasetBody,
    UpdateCategoryBudgetsBody,
    UpdateChildProfileBody,
    UpdateDeviceProfileBody,
    UpdateScheduleMatrixBody,
    UpdateWebPolicyRequest,
    UpsertDomainCatalogEntryBody,
    WebCategoryRuleSchema,
    WebPolicy,
    WipeChildDataResponse,
    normalize_schedule_matrix,
    utc_iso,
    utc_now,
)
from ogk_shared.win_asyncio import (
    enable_windows_vt_console,
    install_windows_proactor_exception_filter,
)

enable_windows_vt_console()


def create_server_app(
    settings: ServerSettings | None = None,
    db_manager: DatabaseManager | None = None,
) -> FastAPI:
    cfg = settings or get_server_settings()
    dbm = db_manager or DatabaseManager(cfg.db_url)
    ws_hub = WebSocketHub()
    auth_rate_limiter = IpRateLimiter(
        max_requests=cfg.auth_rate_limit_max_requests,
        window_seconds=cfg.auth_rate_limit_window_seconds,
    )
    enrollment_rate_limiter = IpRateLimiter(max_requests=20, window_seconds=60)

    @asynccontextmanager
    async def lifespan(_app: FastAPI):
        install_windows_proactor_exception_filter()
        dbm.create_tables()
        with dbm.SessionLocal() as db:
            seed_initial_data(db, cfg)
            purge_expired_server_records(db, cfg.retention_days)

        async def _retention_purge_loop() -> None:
            while True:
                await asyncio.sleep(3600)
                with dbm.SessionLocal() as db:
                    purge_expired_server_records(db, cfg.retention_days)

        async def _agent_staleness_sweep_loop() -> None:
            while True:
                await asyncio.sleep(20)
                try:
                    offline_updates: list[tuple[str, str]] = []
                    with dbm.SessionLocal() as db:
                        online_devs = db.query(Device).filter(Device.online.is_(True)).all()
                        for d in online_devs:
                            paired = is_device_paired(db, d)
                            if not compute_effective_agent_online(
                                db, d, paired=paired, ws_hub=ws_hub
                            ):
                                offline_updates.append((d.id, _format_last_seen(d.last_seen_at)))
                    for dev_id, last_seen_txt in offline_updates:
                        await ws_hub.broadcast_to_parents(
                            dev_id,
                            "agent:status",
                            {"deviceId": dev_id, "online": False, "lastSeenAt": last_seen_txt},
                        )
                except Exception:
                    pass

        purge_task = asyncio.create_task(_retention_purge_loop())
        sweep_task = asyncio.create_task(_agent_staleness_sweep_loop())
        try:
            yield
        finally:
            purge_task.cancel()
            sweep_task.cancel()
            with suppress(asyncio.CancelledError):
                await purge_task
            with suppress(asyncio.CancelledError):
                await sweep_task

    app = FastAPI(
        title="OGK-Server (Người Bạn Đồng Hành)",
        version="1.0.0",
        lifespan=lifespan,
    )

    app.state.settings = cfg
    app.state.db_manager = dbm
    app.state.ws_hub = ws_hub
    app.state.auth_rate_limiter = auth_rate_limiter

    app.add_middleware(
        CORSMiddleware,
        allow_origins=cfg.cors_origins or ["http://localhost:3000", "http://127.0.0.1:3000"],
        allow_credentials=True,
        allow_methods=["*"],
        allow_headers=["*"],
    )

    def get_db():
        yield from dbm.get_session()

    def _client_ip(request: Request) -> str:
        return extract_client_ip(request, trust_proxy_headers=cfg.trust_proxy_headers)

    def _verify_cookie_csrf(
        request: Request,
        session_row: ParentSessionModel | None,
        x_csrf_token: str | None,
        ogk_csrf: str | None,
    ) -> None:
        if request.method.upper() not in ("POST", "PUT", "PATCH", "DELETE"):
            return
        header_csrf = (x_csrf_token or "").strip()
        if not header_csrf:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Thiếu X-CSRF-Token cho phiên cookie.",
            )
        if session_row is not None:
            if not secrets.compare_digest(
                hash_opaque_token(header_csrf), session_row.csrf_token_hash
            ):
                raise HTTPException(
                    status_code=status.HTTP_403_FORBIDDEN,
                    detail="CSRF token không khớp phiên làm việc.",
                )
        elif not ogk_csrf or not secrets.compare_digest(header_csrf, ogk_csrf):
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="CSRF token không hợp lệ.",
            )

        origin = request.headers.get("origin") or request.headers.get("referer")
        if origin:
            parsed = urlparse(origin)
            origin_base = f"{parsed.scheme}://{parsed.netloc}".lower()
            allowed_bases = {o.rstrip("/").lower() for o in cfg.cors_origins}
            host_hdr = (
                request.headers.get("x-forwarded-host")
                or request.headers.get("host")
                or ""
            ).lower()
            if parsed.netloc.lower() != host_hdr and origin_base not in allowed_bases:
                raise HTTPException(
                    status_code=status.HTTP_403_FORBIDDEN,
                    detail="Nguồn gốc yêu cầu (Origin/Host) không khớp chính sách CSRF.",
                )

    def get_current_user(
        request: Request,
        authorization: Annotated[str | None, Header()] = None,
        x_csrf_token: Annotated[str | None, Header(alias="X-CSRF-Token")] = None,
        ogk_session: Annotated[str | None, Cookie()] = None,
        ogk_csrf: Annotated[str | None, Cookie()] = None,
        db: Session = Depends(get_db),
    ) -> ParentUser:
        via_cookie = False
        if authorization:
            token = extract_bearer_token(authorization)
        elif ogk_session:
            token = ogk_session
            via_cookie = True
        else:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Thiếu thông tin xác thực phiên làm việc.",
            )

        claims = decode_access_token(token, cfg)
        role = str(claims.get("role") or "")
        if role not in ("parent", "child-view", "admin"):
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Vai trò token không hợp lệ cho cổng người dùng.",
            )

        session_row: ParentSessionModel | None = None
        jti = claims.get("jti")
        if jti:
            session_row = (
                db.query(ParentSessionModel)
                .filter(ParentSessionModel.id == str(jti))
                .first()
            )
            if (
                not session_row
                or session_row.revoked
                or ensure_utc(session_row.expires_at) <= utc_now()
            ):
                raise HTTPException(
                    status_code=status.HTTP_401_UNAUTHORIZED,
                    detail="Phiên làm việc đã bị hủy hoặc hết hạn.",
                )

        if via_cookie:
            _verify_cookie_csrf(request, session_row, x_csrf_token, ogk_csrf)

        user = db.query(ParentUser).filter(ParentUser.id == claims["sub"]).first()
        if not user:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Tài khoản không tồn tại.",
            )
        return user

    def require_roles(*allowed_roles: str):
        def _dep(user: ParentUser = Depends(get_current_user)) -> ParentUser:
            user_role = getattr(user, "role", "parent") or "parent"
            if user_role not in allowed_roles:
                raise HTTPException(
                    status_code=status.HTTP_403_FORBIDDEN,
                    detail=f"Vai trò '{user_role}' không có quyền thực hiện thao tác này.",
                )
            return user

        return _dep

    require_parent = require_roles("parent")
    require_reader = require_roles("parent", "child-view", "admin")
    require_admin = require_roles("admin")

    def require_agent_device(
        authorization: Annotated[str | None, Header()] = None,
        db: Session = Depends(get_db),
    ) -> Device:
        token = extract_bearer_token(authorization)
        claims = decode_access_token(token, cfg)
        if claims.get("role") != "agent":
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Token không thuộc quyền OGK-Agent.",
            )
        device_id = str(claims["sub"])
        if is_device_revoked(db, device_id):
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Thiết bị đã bị gỡ bỏ và thu hồi quyền truy cập.",
            )
        return get_device_or_404(db, device_id)

    @app.get("/health")
    def health() -> dict[str, Any]:
        return {
            "status": "ok",
            "service": "ogk-server",
            "offlineGraceDays": cfg.offline_grace_days,
            "offlineGraceMode": cfg.offline_grace_mode.value,
            "serverTime": utc_iso(),
        }

    # === 1. Parent Auth (Argon2id/scrypt, min 10 chars, 5-fail lockout, IP rate limit, TOTP 2FA) ===

    def enforce_rate_limit(
        limiter: IpRateLimiter, request: Request, *, action_label: str = "xác thực"
    ) -> None:
        client_ip = extract_client_ip(
            request, trust_proxy_headers=cfg.trust_proxy_headers
        )
        limiter.check_or_raise(client_ip, action_label=action_label)

    def _check_account_lockout(user: ParentUser) -> None:
        if not user.locked_until:
            return
        locked_until = ensure_utc(user.locked_until)
        now = utc_now()
        if locked_until > now:
            remaining_sec = max(1, int((locked_until - now).total_seconds()))
            remaining_min = max(1, (remaining_sec + 59) // 60)
            raise HTTPException(
                status_code=status.HTTP_423_LOCKED,
                detail=f"Tài khoản đang tạm khóa {remaining_min} phút do nhập sai quá {cfg.auth_max_failed_attempts} lần.",
                headers={"Retry-After": str(remaining_sec)},
            )
        # Lock window expired naturally; counter resets cleanly
        user.locked_until = None
        user.failed_login_attempts = 0

    def _record_failed_attempt(db: Session, user: ParentUser) -> None:
        now = utc_now()
        if user.locked_until and ensure_utc(user.locked_until) <= now:
            user.failed_login_attempts = 0
            user.locked_until = None

        user.failed_login_attempts = (user.failed_login_attempts or 0) + 1
        if user.failed_login_attempts >= cfg.auth_max_failed_attempts:
            user.locked_until = now + timedelta(minutes=cfg.auth_lockout_minutes)
            user.failed_login_attempts = 0
            db.commit()
            raise HTTPException(
                status_code=status.HTTP_423_LOCKED,
                detail=f"Tài khoản đã bị khóa tạm {cfg.auth_lockout_minutes} phút do nhập sai {cfg.auth_max_failed_attempts} lần liên tiếp.",
                headers={"Retry-After": str(cfg.auth_lockout_minutes * 60)},
            )
        db.commit()

    def _reset_failed_attempts(user: ParentUser) -> None:
        user.failed_login_attempts = 0
        user.locked_until = None

    def _issue_user_session(
        db: Session,
        response: Response,
        request: Request,
        user: ParentUser,
    ) -> ParentLoginResponse:
        now = utc_now()
        user_role = getattr(user, "role", "parent") or "parent"
        session_id = f"sess-{uuid.uuid4().hex[:16]}"
        csrf_token = secrets.token_urlsafe(24)
        expires_at = now + timedelta(minutes=cfg.parent_session_minutes)
        db.add(
            ParentSessionModel(
                id=session_id,
                user_id=user.id,
                role=user_role,
                csrf_token_hash=hash_opaque_token(csrf_token),
                ip_address=_client_ip(request),
                expires_at=expires_at,
                revoked=False,
            )
        )
        db.commit()

        token, expires_in = create_access_token(
            subject=user.id,
            role=user_role,
            settings=cfg,
            jti=session_id,
            extra={
                "username": user.username,
                "childId": getattr(user, "child_id", None),
            },
        )
        samesite_val = (
            cfg.cookie_samesite.lower()
            if cfg.cookie_samesite.lower() in ("lax", "strict", "none")
            else "lax"
        )
        response.set_cookie(
            key="ogk_session",
            value=token,
            max_age=expires_in,
            httponly=True,
            secure=bool(cfg.cookie_secure),
            samesite=samesite_val,  # type: ignore[arg-type]
            path="/",
        )
        response.set_cookie(
            key="ogk_csrf",
            value=csrf_token,
            max_age=expires_in,
            httponly=False,
            secure=bool(cfg.cookie_secure),
            samesite=samesite_val,  # type: ignore[arg-type]
            path="/",
        )
        return ParentLoginResponse(
            token=token,
            accessToken=token,
            expiresIn=expires_in,
            username=user.username,
            role=user_role,  # type: ignore[arg-type]
            childId=getattr(user, "child_id", None),
            csrfToken=csrf_token,
            requiresTotp=False,
            totpEnabled=bool(user.totp_enabled and user.totp_secret),
        )

    @app.post("/api/v1/auth/login", response_model=ParentLoginResponse)
    def parent_login(
        request: Request,
        response: Response,
        body: ParentLoginRequest,
        db: Session = Depends(get_db),
    ) -> ParentLoginResponse:
        enforce_rate_limit(auth_rate_limiter, request)

        identifier = (body.username or body.email or "").strip()
        if not identifier or not body.password:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Vui lòng nhập tài khoản và mật khẩu.",
            )
        validate_password_policy(body.password, cfg.password_min_length)

        user = (
            db.query(ParentUser)
            .filter(
                (ParentUser.username == identifier) | (ParentUser.email == identifier)
            )
            .first()
        )
        if not user:
            verify_dummy_password(body.password)
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Sai tài khoản hoặc mật khẩu phụ huynh.",
            )

        _check_account_lockout(user)

        if not verify_password(body.password, user.password_hash):
            _record_failed_attempt(db, user)
            remaining = max(0, cfg.auth_max_failed_attempts - (user.failed_login_attempts or 0))
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail=f"Sai tài khoản hoặc mật khẩu phụ huynh (còn {remaining} lần thử trước khi khóa {cfg.auth_lockout_minutes} phút).",
            )

        if needs_password_rehash(user.password_hash):
            user.password_hash = hash_password(body.password)

        plain_totp_secret = decrypt_server_field(user.totp_secret, cfg)
        totp_active = bool(user.totp_enabled and plain_totp_secret)
        if totp_active and plain_totp_secret:
            if body.totpCode:
                if not verify_totp(plain_totp_secret, body.totpCode):
                    _record_failed_attempt(db, user)
                    raise HTTPException(
                        status_code=status.HTTP_401_UNAUTHORIZED,
                        detail="Mã xác thực 2FA (TOTP) không chính xác.",
                    )
            else:
                _reset_failed_attempts(user)
                db.commit()
                challenge_token, challenge_ttl = create_access_token(
                    subject=user.id,
                    role="parent_2fa_challenge",
                    settings=cfg,
                    extra={"username": user.username},
                    expires_minutes=5,
                )
                return ParentLoginResponse(
                    token="",
                    accessToken="",
                    expiresIn=challenge_ttl,
                    username=user.username,
                    role=getattr(user, "role", "parent") or "parent",  # type: ignore[arg-type]
                    childId=getattr(user, "child_id", None),
                    requiresTotp=True,
                    challengeToken=challenge_token,
                    totpEnabled=True,
                )

        _reset_failed_attempts(user)
        db.commit()
        return _issue_user_session(db, response, request, user)

    @app.post("/api/v1/auth/login/totp", response_model=ParentLoginResponse)
    def parent_login_totp(
        request: Request,
        response: Response,
        body: ParentTotpLoginRequest,
        db: Session = Depends(get_db),
    ) -> ParentLoginResponse:
        enforce_rate_limit(auth_rate_limiter, request)

        claims = decode_access_token(body.challengeToken, cfg)
        if claims.get("role") != "parent_2fa_challenge":
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Phiên thử thách TOTP không hợp lệ.",
            )

        user = db.query(ParentUser).filter(ParentUser.id == claims["sub"]).first()
        if not user:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Tài khoản phụ huynh không tồn tại.",
            )

        _check_account_lockout(user)

        plain_totp_secret = decrypt_server_field(user.totp_secret, cfg)
        if not user.totp_enabled or not plain_totp_secret:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Tài khoản chưa bật xác thực 2 yếu tố TOTP.",
            )

        if not verify_totp(plain_totp_secret, body.code):
            _record_failed_attempt(db, user)
            remaining = max(0, cfg.auth_max_failed_attempts - (user.failed_login_attempts or 0))
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail=f"Mã TOTP 6 chữ số không đúng hoặc đã hết hạn (còn {remaining} lần thử).",
            )

        _reset_failed_attempts(user)
        db.commit()
        return _issue_user_session(db, response, request, user)

    @app.post("/api/v1/auth/logout")
    def parent_logout(
        request: Request,
        response: Response,
        authorization: Annotated[str | None, Header()] = None,
        x_csrf_token: Annotated[str | None, Header(alias="X-CSRF-Token")] = None,
        ogk_session: Annotated[str | None, Cookie()] = None,
        ogk_csrf: Annotated[str | None, Cookie()] = None,
        db: Session = Depends(get_db),
    ) -> dict[str, bool]:
        token: str | None = None
        via_cookie = False
        if authorization:
            token = extract_bearer_token(authorization)
        elif ogk_session:
            token = ogk_session
            via_cookie = True

        if token:
            claims = decode_access_token(token, cfg)
            jti = claims.get("jti")
            session_row = (
                db.query(ParentSessionModel)
                .filter(ParentSessionModel.id == str(jti))
                .first()
                if jti
                else None
            )
            if via_cookie:
                _verify_cookie_csrf(request, session_row, x_csrf_token, ogk_csrf)
            if session_row:
                session_row.revoked = True
                db.commit()

        response.delete_cookie("ogk_session", path="/")
        response.delete_cookie("ogk_csrf", path="/")
        return {"ok": True}

    @app.get("/api/v1/auth/me", response_model=ParentProfileResponse)
    def get_parent_profile(
        parent: ParentUser = Depends(require_reader),
    ) -> ParentProfileResponse:
        return ParentProfileResponse(
            id=parent.id,
            username=parent.username,
            fullName=parent.full_name,
            role=getattr(parent, "role", "parent") or "parent",  # type: ignore[arg-type]
            childId=getattr(parent, "child_id", None),
            totpEnabled=bool(parent.totp_enabled and parent.totp_secret),
        )

    @app.post("/api/v1/auth/totp/setup", response_model=TotpSetupResponse)
    def setup_parent_totp(
        request: Request,
        parent: ParentUser = Depends(require_parent),
        db: Session = Depends(get_db),
    ) -> TotpSetupResponse:
        enforce_rate_limit(auth_rate_limiter, request)
        secret = generate_totp_secret()
        parent.totp_pending_secret = encrypt_server_field(secret, cfg)
        db.commit()
        issuer = "OGK Nguoi Ban Dong Hanh"
        return TotpSetupResponse(
            secret=secret,
            otpauthUri=build_totp_uri(secret, parent.username, issuer=issuer),
            issuer=issuer,
            accountName=parent.username,
            totpEnabled=bool(parent.totp_enabled and parent.totp_secret),
        )

    @app.post("/api/v1/auth/totp/enable", response_model=ParentProfileResponse)
    def enable_parent_totp(
        request: Request,
        body: TotpCodeBody,
        parent: ParentUser = Depends(require_parent),
        db: Session = Depends(get_db),
    ) -> ParentProfileResponse:
        enforce_rate_limit(auth_rate_limiter, request)
        pending_plain = decrypt_server_field(parent.totp_pending_secret, cfg)
        if not pending_plain:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Chưa khởi tạo mã bí mật TOTP. Vui lòng tạo mã QR trước.",
            )
        if not verify_totp(pending_plain, body.code):
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Mã TOTP 6 chữ số không chính xác. Vui lòng kiểm tra ứng dụng Authenticator và thử lại.",
            )
        parent.totp_secret = encrypt_server_field(pending_plain, cfg)
        parent.totp_pending_secret = None
        parent.totp_enabled = True
        parent.is_2fa_enabled = True
        db.commit()
        return ParentProfileResponse(
            id=parent.id,
            username=parent.username,
            fullName=parent.full_name,
            role=getattr(parent, "role", "parent") or "parent",  # type: ignore[arg-type]
            childId=getattr(parent, "child_id", None),
            totpEnabled=True,
        )

    @app.post("/api/v1/auth/totp/disable", response_model=ParentProfileResponse)
    def disable_parent_totp(
        request: Request,
        body: TotpDisableBody,
        parent: ParentUser = Depends(require_parent),
        db: Session = Depends(get_db),
    ) -> ParentProfileResponse:
        enforce_rate_limit(auth_rate_limiter, request)
        if not verify_password(body.password, parent.password_hash):
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Mật khẩu hiện tại không đúng.",
            )
        plain_secret = decrypt_server_field(parent.totp_secret, cfg)
        if parent.totp_enabled and plain_secret:
            if not body.code or not verify_totp(plain_secret, body.code):
                raise HTTPException(
                    status_code=status.HTTP_401_UNAUTHORIZED,
                    detail="Cần nhập mã TOTP 6 chữ số hợp lệ để tắt xác thực 2 yếu tố.",
                )
        parent.totp_secret = None
        parent.totp_pending_secret = None
        parent.totp_enabled = False
        parent.is_2fa_enabled = False
        db.commit()
        return ParentProfileResponse(
            id=parent.id,
            username=parent.username,
            fullName=parent.full_name,
            role=getattr(parent, "role", "parent") or "parent",  # type: ignore[arg-type]
            childId=getattr(parent, "child_id", None),
            totpEnabled=False,
        )

    @app.post("/api/v1/auth/change-password")
    def change_parent_password(
        request: Request,
        body: ParentChangePasswordBody,
        parent: ParentUser = Depends(require_parent),
        db: Session = Depends(get_db),
    ) -> dict[str, bool]:
        enforce_rate_limit(auth_rate_limiter, request)
        if not verify_password(body.currentPassword, parent.password_hash):
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Mật khẩu hiện tại không chính xác.",
            )
        validate_password_policy(body.newPassword, cfg.password_min_length)
        if body.newPassword == body.currentPassword:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Mật khẩu mới phải khác mật khẩu hiện tại.",
            )
        parent.password_hash = hash_password(body.newPassword)
        db.commit()
        return {"ok": True}

    @app.get("/api/v1/admin/overview")
    def get_admin_overview(
        admin: ParentUser = Depends(require_admin),
        db: Session = Depends(get_db),
    ) -> dict[str, Any]:
        return {
            "adminId": admin.id,
            "role": getattr(admin, "role", "admin"),
            "parentsCount": db.query(ParentUser).filter(ParentUser.role == "parent").count(),
            "childrenCount": db.query(ChildProfileModel).count(),
            "devicesCount": db.query(Device).count(),
            "revokedDevicesCount": db.query(RevokedDeviceModel).count(),
            "retentionDays": cfg.retention_days,
        }

    # === 2. Enrollment (8-char code, 10-min TTL, Refresh Token rotation) ===

    @app.post(
        "/api/v1/enrollment/codes", response_model=EnrollmentCodeCreateResponse
    )
    def create_enrollment_code(
        body: EnrollmentCodeCreateRequest,
        parent: ParentUser = Depends(require_parent),
        db: Session = Depends(get_db),
    ) -> EnrollmentCodeCreateResponse:
        code = generate_enrollment_code(8)
        while db.query(EnrollmentCode).filter(EnrollmentCode.code == code).first():
            code = generate_enrollment_code(8)

        linked_child_id = body.childId
        if linked_child_id:
            child_obj = get_owned_child_or_404(db, linked_child_id, parent)
            child_name = child_obj.name
            child_age = child_obj.age
        else:
            child_obj = ensure_device_child_profile(
                db,
                parent_id=parent.id,
                child_name=body.childName,
                child_age=body.childAge,
            )
            linked_child_id = child_obj.id
            child_name = child_obj.name
            child_age = child_obj.age

        now = utc_now()
        ttl = timedelta(minutes=cfg.enrollment_ttl_minutes)
        expires_at = now + ttl

        row = EnrollmentCode(
            code=code,
            parent_id=parent.id,
            child_id=linked_child_id,
            device_name=body.deviceName,
            child_name=child_name,
            child_age=child_age,
            expires_at=expires_at,
        )
        db.add(row)
        db.commit()

        return EnrollmentCodeCreateResponse(
            code=code,
            expiresAt=utc_iso(expires_at),
            expiresInSeconds=int(ttl.total_seconds()),
        )

    @app.get(
        "/api/v1/enrollment/codes/{code}",
        response_model=EnrollmentCodeStatusResponse,
    )
    def get_enrollment_code_status(
        code: str,
        parent: ParentUser = Depends(require_parent),
        db: Session = Depends(get_db),
    ) -> EnrollmentCodeStatusResponse:
        normalized_code = code.strip().upper()
        entry = (
            db.query(EnrollmentCode)
            .filter(
                EnrollmentCode.code == normalized_code,
                EnrollmentCode.parent_id == parent.id,
            )
            .first()
        )
        if not entry:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail="Không tìm thấy mã ghép đôi.",
            )
        if entry.used_at is not None:
            code_status = "used"
        elif ensure_utc(entry.expires_at) <= utc_now():
            code_status = "expired"
        else:
            code_status = "pending"

        return EnrollmentCodeStatusResponse(
            code=entry.code,
            status=code_status,
            usedDeviceId=entry.used_device_id,
            expiresAt=utc_iso(entry.expires_at),
        )

    @app.post("/api/v1/enrollment/pair", response_model=EnrollmentPairResponse)
    async def pair_device(
        request: Request,
        body: EnrollmentPairRequest,
        db: Session = Depends(get_db),
    ) -> EnrollmentPairResponse:
        enforce_rate_limit(enrollment_rate_limiter, request)
        normalized_code = body.code.strip().upper()
        entry = (
            db.query(EnrollmentCode)
            .filter(EnrollmentCode.code == normalized_code)
            .first()
        )
        if not entry:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail="Mã ghép đôi 8 ký tự không tồn tại.",
            )
        if entry.used_at is not None:
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail="Mã ghép đôi này đã được sử dụng. Vui lòng tạo mã mới trên App Phụ huynh.",
            )

        now = utc_now()
        if ensure_utc(entry.expires_at) <= now:
            raise HTTPException(
                status_code=status.HTTP_410_GONE,
                detail="Mã ghép đôi đã hết hạn (quá 10 phút). Vui lòng tạo mã mới trên Dashboard.",
            )

        fp_hash = hash_device_secret(body.deviceFingerprint)
        fp_marker = f"sha256:{fp_hash}"
        device = (
            db.query(Device)
            .filter(
                (Device.device_fingerprint_hash == fp_hash)
                | (Device.device_fingerprint == fp_marker)
                | (Device.device_fingerprint == body.deviceFingerprint)
            )
            .first()
        )
        if device and is_device_revoked(db, device.id):
            device = None

        child_obj = ensure_device_child_profile(
            db,
            parent_id=entry.parent_id,
            child_name=entry.child_name,
            child_age=entry.child_age,
            child_id=entry.child_id,
        )
        if not device:
            device_id = f"dev-{uuid.uuid4().hex[:10]}"
            device = Device(
                id=device_id,
                parent_id=entry.parent_id,
                child_id=child_obj.id,
                device_fingerprint=fp_marker,
                device_fingerprint_hash=fp_hash,
                device_name=body.deviceName or entry.device_name,
                child_name=child_obj.name,
                child_age=child_obj.age,
                age_tier=child_obj.age_tier or "9-11",
                used_minutes_today=0,
                bonus_minutes=0,
                entertainment_remaining=60,
                limit_paused_today=False,
                locked_by_parent=False,
                safe_search_enabled=True,
                policy_version=1,
                online=True,
                last_seen_at=now,
                consent_date=now.strftime("%d/%m/%Y"),
            )
            db.add(device)
            db.flush()
            seed_device_defaults(db, device)
        else:
            device.device_fingerprint = fp_marker
            device.device_fingerprint_hash = fp_hash
            device.child_id = child_obj.id
            device.child_name = child_obj.name
            device.child_age = child_obj.age
            device.age_tier = child_obj.age_tier or device.age_tier
            device.device_name = body.deviceName or device.device_name
            device.online = True
            device.last_seen_at = now

        hmac_key = resolve_device_hmac_key(db, device, cfg)
        entry.used_at = now
        entry.used_device_id = device.id

        access_token, expires_in = create_access_token(
            subject=device.id,
            role="agent",
            settings=cfg,
            extra={"fingerprintHash": fp_hash},
        )
        raw_refresh = f"ogk_rt_{secrets.token_urlsafe(36)}"
        db.add(
            DeviceRefreshToken(
                id=f"rt-{uuid.uuid4().hex[:10]}",
                device_id=device.id,
                token_hash=hash_opaque_token(raw_refresh),
                expires_at=now + timedelta(days=cfg.refresh_token_days),
            )
        )
        record_audit_log(
            db,
            device_id=device.id,
            actor="agent",
            actor_ip=_client_ip(request),
            action="device_enrolled",
            new_value={
                "deviceId": device.id,
                "childId": child_obj.id,
                "deviceName": device.device_name,
            },
            details={
                "code": normalized_code,
                "osVersion": body.osVersion,
                "deviceName": device.device_name,
                "childId": child_obj.id,
            },
        )
        db.commit()

        await ws_hub.broadcast_to_parents(
            device.id,
            "agent:status",
            {
                "deviceId": device.id,
                "online": True,
                "paired": True,
                "lastSeenAt": "Vừa xong",
            },
        )

        return EnrollmentPairResponse(
            deviceId=device.id,
            childId=child_obj.id,
            accessToken=access_token,
            refreshToken=raw_refresh,
            policyHmacKey=hmac_key,
            expiresIn=expires_in,
            policyVersion=device.policy_version,
        )

    @app.post("/api/v1/enrollment/refresh", response_model=TokenRefreshResponse)
    def refresh_agent_token(
        body: TokenRefreshRequest, db: Session = Depends(get_db)
    ) -> TokenRefreshResponse:
        if is_device_revoked(db, body.deviceId):
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Thiết bị đã bị gỡ bỏ và thu hồi chứng chỉ truy cập.",
            )
        token_hash = hash_opaque_token(body.refreshToken)
        rt_row = (
            db.query(DeviceRefreshToken)
            .filter(
                DeviceRefreshToken.device_id == body.deviceId,
                DeviceRefreshToken.token_hash == token_hash,
                DeviceRefreshToken.revoked.is_(False),
            )
            .first()
        )
        if not rt_row:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Refresh token không hợp lệ hoặc đã bị thu hồi.",
            )

        now = utc_now()
        if ensure_utc(rt_row.expires_at) <= now:
            rt_row.revoked = True
            db.commit()
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Refresh token đã hết hạn.",
            )

        device = get_device_or_404(db, body.deviceId)
        hmac_key = resolve_device_hmac_key(db, device, cfg)

        # Rotate refresh token
        rt_row.revoked = True
        new_refresh = f"ogk_rt_{secrets.token_urlsafe(36)}"
        db.add(
            DeviceRefreshToken(
                id=f"rt-{uuid.uuid4().hex[:10]}",
                device_id=body.deviceId,
                token_hash=hash_opaque_token(new_refresh),
                expires_at=now + timedelta(days=cfg.refresh_token_days),
            )
        )
        access_token, expires_in = create_access_token(
            subject=body.deviceId,
            role="agent",
            settings=cfg,
        )
        db.commit()

        return TokenRefreshResponse(
            accessToken=access_token,
            refreshToken=new_refresh,
            policyHmacKey=hmac_key,
            expiresIn=expires_in,
        )

    # === 3. 1 Parent : N Children : M Devices & Parent Dashboard REST API ===

    @app.get("/api/v1/children", response_model=list[ChildProfileSchema])
    def list_children(
        user: ParentUser = Depends(require_reader),
        db: Session = Depends(get_db),
    ) -> list[ChildProfileSchema]:
        role = getattr(user, "role", "parent") or "parent"
        query = db.query(ChildProfileModel)
        if role == "parent":
            query = query.filter(ChildProfileModel.parent_id == user.id)
        elif role == "child-view":
            if getattr(user, "child_id", None):
                query = query.filter(ChildProfileModel.id == user.child_id)
            else:
                query = query.filter(ChildProfileModel.parent_id == user.id)
        children = query.order_by(ChildProfileModel.created_at.asc()).all()
        result: list[ChildProfileSchema] = []
        for child in children:
            devs = (
                db.query(Device)
                .filter(Device.child_id == child.id)
                .all()
            )
            active_devs = [
                d for d in devs
                if not is_device_revoked(db, d.id) and is_device_paired(db, d)
            ]
            result.append(
                ChildProfileSchema(
                    id=child.id,
                    parentId=child.parent_id,
                    name=child.name,
                    age=child.age,
                    ageTier=AgeTierId(child.age_tier or "9-11"),
                    deviceCount=len(active_devs),
                    deviceIds=[d.id for d in active_devs],
                    createdAt=utc_iso(child.created_at),
                )
            )
        return result

    @app.post(
        "/api/v1/children",
        response_model=ChildProfileSchema,
        status_code=status.HTTP_201_CREATED,
    )
    def create_child_profile(
        body: CreateChildProfileBody,
        parent: ParentUser = Depends(require_parent),
        db: Session = Depends(get_db),
    ) -> ChildProfileSchema:
        tier = (
            body.ageTier.value
            if body.ageTier
            else ("6-8" if body.age <= 8 else "9-11" if body.age <= 11 else "12-14")
        )
        child = ChildProfileModel(
            id=f"child-{uuid.uuid4().hex[:10]}",
            parent_id=parent.id,
            name=body.name.strip(),
            age=int(body.age),
            age_tier=tier,
        )
        db.add(child)
        db.commit()
        db.refresh(child)
        return ChildProfileSchema(
            id=child.id,
            parentId=child.parent_id,
            name=child.name,
            age=child.age,
            ageTier=AgeTierId(child.age_tier),
            deviceCount=0,
            deviceIds=[],
            createdAt=utc_iso(child.created_at),
        )

    @app.patch("/api/v1/children/{child_id}", response_model=ChildProfileSchema)
    def update_child_profile(
        child_id: str,
        body: UpdateChildProfileBody,
        parent: ParentUser = Depends(require_parent),
        db: Session = Depends(get_db),
    ) -> ChildProfileSchema:
        child = get_owned_child_or_404(db, child_id, parent)
        if body.name is not None and body.name.strip():
            child.name = body.name.strip()
        if body.age is not None:
            child.age = int(body.age)
        if body.ageTier is not None:
            child.age_tier = body.ageTier.value
        devs = db.query(Device).filter(Device.child_id == child.id).all()
        for dev in devs:
            dev.child_name = child.name
            dev.child_age = child.age
            dev.age_tier = child.age_tier
            dev.policy_version += 1
        db.commit()
        active_devs = [
            d for d in devs
            if not is_device_revoked(db, d.id) and is_device_paired(db, d)
        ]
        return ChildProfileSchema(
            id=child.id,
            parentId=child.parent_id,
            name=child.name,
            age=child.age,
            ageTier=AgeTierId(child.age_tier),
            deviceCount=len(active_devs),
            deviceIds=[d.id for d in active_devs],
            createdAt=utc_iso(child.created_at),
        )

    @app.delete(
        "/api/v1/children/{child_id}/data",
        response_model=WipeChildDataResponse,
    )
    async def wipe_child_data(
        request: Request,
        child_id: str,
        parent: ParentUser = Depends(require_parent),
        db: Session = Depends(get_db),
    ) -> WipeChildDataResponse:
        child = get_owned_child_or_404(db, child_id, parent)
        devices = (
            db.query(Device)
            .filter(
                Device.parent_id == parent.id,
                Device.child_id == child.id,
            )
            .all()
        )
        res, wipe_cmds = wipe_child_and_devices_data(
            db,
            child_id=child.id,
            devices=devices,
            actor=parent.username,
            actor_ip=_client_ip(request),
        )
        for cmd in wipe_cmds:
            dev = next((d for d in devices if d.id == cmd.device_id), None)
            await ws_hub.push_command_to_agent(
                cmd.device_id,
                {
                    "id": cmd.id,
                    "type": "wipe_child_data",
                    "title": cmd.title,
                    "message": cmd.message,
                    "sentAt": cmd.sent_at,
                    "policyVersion": dev.policy_version if dev else 1,
                },
                wait_ack_seconds=1.5,
            )
        return res

    @app.delete(
        "/api/v1/children/{child_id}",
        response_model=DeleteChildProfileResponse,
    )
    async def delete_child_profile(
        request: Request,
        child_id: str,
        parent: ParentUser = Depends(require_parent),
        db: Session = Depends(get_db),
    ) -> DeleteChildProfileResponse:
        child = get_owned_child_or_404(db, child_id, parent)
        child_name = child.name
        devices = (
            db.query(Device)
            .filter(
                Device.parent_id == parent.id,
                Device.child_id == child.id,
            )
            .all()
        )
        revoked_device_ids = [
            d.id for d in devices if not is_device_revoked(db, d.id)
        ]

        wipe_cmds: list[RemoteCommandModel] = []
        if devices:
            _, wipe_cmds = wipe_child_and_devices_data(
                db,
                child_id=child.id,
                devices=devices,
                actor=parent.username,
                actor_ip=_client_ip(request),
            )
            for dev in devices:
                db.query(DeviceRefreshToken).filter(
                    DeviceRefreshToken.device_id == dev.id
                ).update({"revoked": True}, synchronize_session=False)
                if not is_device_revoked(db, dev.id):
                    db.add(
                        RevokedDeviceModel(
                            device_id=dev.id,
                            parent_id=parent.id,
                            reason="child_profile_deleted",
                        )
                    )
                dev.online = False
                dev.child_id = None
        else:
            db.query(ActivityEventModel).filter(
                ActivityEventModel.child_id == child.id
            ).delete(synchronize_session=False)

        db.query(EnrollmentCode).filter(
            EnrollmentCode.parent_id == parent.id,
            EnrollmentCode.child_id == child.id,
        ).delete(synchronize_session=False)
        db.query(ParentUser).filter(
            ParentUser.child_id == child.id
        ).update({"child_id": None}, synchronize_session=False)

        db.delete(child)
        db.commit()

        for cmd in wipe_cmds:
            dev = next((d for d in devices if d.id == cmd.device_id), None)
            await ws_hub.push_command_to_agent(
                cmd.device_id,
                {
                    "id": cmd.id,
                    "type": "wipe_child_data",
                    "title": cmd.title,
                    "message": cmd.message,
                    "sentAt": cmd.sent_at,
                    "policyVersion": dev.policy_version if dev else 1,
                },
                wait_ack_seconds=0.8,
            )

        for dev_id in revoked_device_ids:
            await ws_hub.broadcast_to_parents(
                dev_id,
                "agent:status",
                {
                    "deviceId": dev_id,
                    "online": False,
                    "paired": False,
                    "revoked": True,
                },
            )

        return DeleteChildProfileResponse(
            ok=True,
            childId=child_id,
            childName=child_name,
            revokedDeviceIds=revoked_device_ids,
        )

    @app.delete("/api/v1/devices/{device_id}")
    async def revoke_and_remove_device(
        request: Request,
        device_id: str,
        parent: ParentUser = Depends(require_parent),
        db: Session = Depends(get_db),
    ) -> dict[str, Any]:
        device = get_owned_device_or_404(db, device_id, parent)
        db.query(DeviceRefreshToken).filter(
            DeviceRefreshToken.device_id == device.id
        ).update({"revoked": True}, synchronize_session=False)
        if not is_device_revoked(db, device.id):
            db.add(
                RevokedDeviceModel(
                    device_id=device.id,
                    parent_id=parent.id,
                    reason="revoked_by_parent",
                )
            )
        device.online = False
        record_audit_log(
            db,
            device_id=device.id,
            actor=parent.username,
            actor_ip=_client_ip(request),
            action="device_revoked",
            old_value={"paired": True, "deviceId": device.id},
            new_value={"paired": False, "revoked": True},
            details={"deviceName": device.device_name},
        )
        db.commit()
        await ws_hub.broadcast_to_parents(
            device.id,
            "agent:status",
            {"deviceId": device.id, "online": False, "paired": False, "revoked": True},
        )
        return {"ok": True, "deviceId": device.id, "revoked": True}

    @app.get(
        "/api/v1/devices",
        response_model=list[ParentDeviceListItemSchema],
    )
    def list_parent_devices(
        user: ParentUser = Depends(require_reader),
        db: Session = Depends(get_db),
    ) -> list[ParentDeviceListItemSchema]:
        from ogk_server.services import _format_last_seen

        role = getattr(user, "role", "parent") or "parent"
        query = db.query(Device)
        if role == "parent":
            query = query.filter(Device.parent_id == user.id)
        elif role == "child-view":
            if getattr(user, "child_id", None):
                query = query.filter(Device.child_id == user.child_id)
            else:
                query = query.filter(Device.parent_id == user.id)
        rows = query.order_by(Device.last_seen_at.desc(), Device.created_at.desc()).all()
        result: list[ParentDeviceListItemSchema] = []
        for d in rows:
            if is_device_revoked(db, d.id):
                continue
            paired = is_device_paired(db, d)
            if not paired:
                continue
            effective_online = compute_effective_agent_online(
                db, d, paired=paired, ws_hub=ws_hub
            )
            result.append(
                ParentDeviceListItemSchema(
                    deviceId=d.id,
                    childId=getattr(d, "child_id", None) or "",
                    deviceName=d.device_name,
                    childName=d.child_name,
                    childAge=d.child_age,
                    online=effective_online,
                    paired=paired,
                    lastSyncedText=_format_last_seen(d.last_seen_at),
                    policyVersion=d.policy_version,
                    createdAt=utc_iso(d.created_at),
                )
            )
        return result

    @app.get(
        "/api/v1/devices/{device_id}/state",
        response_model=OgkStateSnapshotSchema,
    )
    def get_device_state(
        device_id: str,
        user: ParentUser = Depends(require_reader),
        db: Session = Depends(get_db),
    ) -> OgkStateSnapshotSchema:
        device = get_owned_device_or_404(db, device_id, user)
        if is_device_revoked(db, device.id) or not is_device_paired(db, device):
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail="Thiết bị chưa được ghép đôi hoặc đã bị thu hồi.",
            )
        return build_state_snapshot(db, device, cfg, ws_hub=ws_hub)

    @app.patch(
        "/api/v1/devices/{device_id}/apps/{app_id}",
        response_model=list[AppRuleSchema],
    )
    async def toggle_app_rule(
        device_id: str,
        app_id: str,
        request: Request,
        body: ToggleAppRequest,
        parent: ParentUser = Depends(require_parent),
        db: Session = Depends(get_db),
    ) -> list[AppRuleSchema]:
        device = get_owned_device_or_404(db, device_id, parent)

        rule = (
            db.query(DeviceAppRule)
            .filter(
                DeviceAppRule.device_id == device.id,
                DeviceAppRule.app_id == app_id,
            )
            .first()
        )
        if not rule:
            raise HTTPException(status_code=404, detail="Không tìm thấy ứng dụng.")

        if not body.enabled and is_protected_app_rule(rule.app_id, rule.name):
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Không thể chặn ứng dụng thuộc nhóm trường học, Tổng đài 111 hoặc dịch vụ khẩn cấp.",
            )

        old_state = {
            "enabled": bool(rule.enabled),
            "category": rule.category,
            "blockReason": rule.block_reason,
            "blockDurationLabel": rule.block_duration_label,
        }
        prev_enabled = bool(rule.enabled)
        rule.enabled = body.enabled
        if body.category is not None and body.category != rule.category:
            rule.category = body.category
            icon_for_cat = {
                "Học tập": "math",
                "Trình duyệt": "browser",
                "Giải trí": "video",
                "Game": "game",
                "Khác": "other",
            }.get(body.category, "other")
            rule.icon_type = icon_for_cat
            rule.source = "parent_custom"
        elif getattr(rule, "source", "seed") == "seed":
            rule.source = "parent_custom"

        if body.executableNames is not None:
            cleaned_exes = [
                e.strip().lower() for e in body.executableNames if e and e.strip()
            ]
            rule.executables_json = json.dumps(cleaned_exes)
        if body.sha256Hashes is not None:
            rule.sha256_hashes_json = json.dumps(
                normalize_sha256_list(body.sha256Hashes)
            )
        category_only_edit = (
            body.category is not None
            and prev_enabled == bool(body.enabled)
            and body.reason is None
            and body.durationLabel is None
            and body.durationMinutes is None
            and body.executableNames is None
            and body.sha256Hashes is None
        )
        if body.enabled:
            rule.block_reason = None
            rule.block_duration_label = None
            rule.block_until = None
        elif not category_only_edit:
            cleaned_reason = (body.reason or "").strip()
            cleaned_duration = (body.durationLabel or "").strip()
            rule.block_reason = (
                cleaned_reason
                or "Tạm khóa để con tập trung học tập, xong bài có thể gửi lời xin mở lại."
            )
            if cleaned_duration:
                rule.block_duration_label = cleaned_duration
            elif body.durationMinutes:
                rule.block_duration_label = f"Trong {body.durationMinutes} phút"
            else:
                rule.block_duration_label = "Cho đến khi phụ huynh mở lại"
            rule.block_until = (
                utc_now() + timedelta(minutes=body.durationMinutes)
                if body.durationMinutes
                else None
            )

        device.policy_version += 1
        record_audit_log(
            db,
            device_id=device.id,
            actor=parent.username,
            actor_ip=_client_ip(request),
            action="app_rule_toggled",
            old_value=old_state,
            new_value={
                "enabled": bool(rule.enabled),
                "category": rule.category,
                "blockReason": rule.block_reason,
                "blockDurationLabel": rule.block_duration_label,
            },
            details={
                "appId": app_id,
                "enabled": body.enabled,
                "category": rule.category,
                "sha256Count": len(json.loads(getattr(rule, "sha256_hashes_json", "[]") or "[]")),
                "blockReason": rule.block_reason,
                "blockDurationLabel": rule.block_duration_label,
                "policyVersion": device.policy_version,
            },
        )
        db.commit()
        db.refresh(device)

        apps_payload = serialize_apps(device)
        await ws_hub.broadcast_to_parents(
            device.id,
            "rule:updated",
            {"apps": [a.model_dump() for a in apps_payload]},
        )
        await ws_hub.broadcast_to_agent(
            device.id,
            "policy:updated",
            {"policyVersion": device.policy_version},
        )
        return apps_payload

    @app.post(
        "/api/v1/devices/{device_id}/apps/rescan",
        response_model=list[AppRuleSchema],
    )
    async def request_device_apps_rescan(
        device_id: str,
        parent: ParentUser = Depends(require_parent),
        db: Session = Depends(get_db),
    ) -> list[AppRuleSchema]:
        device = get_owned_device_or_404(db, device_id, parent)
        sent_label = utc_now().astimezone().strftime("%H:%M")
        cmd = RemoteCommandModel(
            id=f"cmd-{uuid.uuid4().hex[:10]}",
            device_id=device.id,
            cmd_type="rescan_apps",
            title="Quét lại ứng dụng trên máy trẻ",
            message="Phụ huynh yêu cầu cập nhật danh sách ứng dụng thực tế trên máy.",
            sent_at=sent_label,
            status="pending",
        )
        db.add(cmd)
        db.commit()
        await ws_hub.broadcast_to_agent(
            device.id,
            "apps:rescan",
            {"deviceId": device.id, "commandId": cmd.id},
        )
        return serialize_apps(device)

    @app.patch(
        "/api/v1/devices/{device_id}/web-categories/{category_id}",
        response_model=list[WebCategoryRuleSchema],
    )
    async def update_web_category_policy(
        device_id: str,
        category_id: str,
        request: Request,
        body: UpdateWebPolicyRequest,
        parent: ParentUser = Depends(require_parent),
        db: Session = Depends(get_db),
    ) -> list[WebCategoryRuleSchema]:
        device = get_owned_device_or_404(db, device_id, parent)

        canonical_id = LEGACY_WEB_CATEGORY_MAP.get(category_id, category_id)
        defaults = get_default_web_categories_for_age(device.age_tier)
        spec = next((d for d in defaults if d["id"] == canonical_id), None)

        all_rows = (
            db.query(DeviceWebCategory)
            .filter(DeviceWebCategory.device_id == device.id)
            .order_by(DeviceWebCategory.pk.asc())
            .all()
        )
        matching_rows = [
            row
            for row in all_rows
            if LEGACY_WEB_CATEGORY_MAP.get(row.category_id, row.category_id) == canonical_id
            or row.category_id == category_id
        ]
        # Prefer exact canonical row if present, otherwise lowest pk legacy row; delete any duplicates
        cat = next(
            (r for r in matching_rows if r.category_id == canonical_id),
            matching_rows[0] if matching_rows else None,
        )
        for dup in matching_rows:
            if cat is not None and dup.pk != cat.pk:
                db.delete(dup)

        if not cat:
            if not spec:
                raise HTTPException(status_code=404, detail="Không tìm thấy danh mục web.")
            cat = DeviceWebCategory(
                device_id=device.id,
                category_id=canonical_id,
                name=str(spec["name"]),
                policy=body.policy.value,
            )
            db.add(cat)
            db.flush()
        else:
            if spec and cat.category_id != canonical_id:
                cat.category_id = canonical_id
                cat.name = str(spec["name"])

        if body.policy != WebPolicy.ALLOW and is_protected_web_category(
            cat.category_id, cat.name
        ):
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Không thể chặn hoặc hạn chế cổng thông tin trường học, Tổng đài 111 hoặc dịch vụ cứu hộ khẩn cấp.",
            )

        old_web = {"policy": cat.policy, "reason": cat.reason}
        cat.policy = body.policy.value
        if body.policy == WebPolicy.ALLOW:
            cat.reason = None
        elif body.reason is not None:
            cleaned_web_reason = body.reason.strip()
            cat.reason = cleaned_web_reason or None
        elif body.policy == WebPolicy.BLOCK and not cat.reason:
            cat.reason = (
                f"Danh mục web “{cat.name}” đang bị chặn theo thỏa thuận gia đình."
            )
        device.policy_version += 1
        record_audit_log(
            db,
            device_id=device.id,
            actor=parent.username,
            actor_ip=_client_ip(request),
            action="web_category_updated",
            old_value=old_web,
            new_value={"policy": cat.policy, "reason": cat.reason},
            details={
                "categoryId": canonical_id,
                "policy": cat.policy,
                "reason": cat.reason,
                "policyVersion": device.policy_version,
            },
        )
        db.commit()
        db.expire(device, ["web_categories"])
        db.refresh(device)

        cats_payload = serialize_web_categories(device)
        await ws_hub.broadcast_to_parents(
            device.id,
            "rule:updated",
            {"webCategories": [c.model_dump() for c in cats_payload]},
        )
        await ws_hub.broadcast_to_agent(
            device.id,
            "policy:updated",
            {"policyVersion": device.policy_version},
        )
        return cats_payload

    @app.patch(
        "/api/v1/devices/{device_id}/safesearch",
        response_model=ToggleSafeSearchResponse,
    )
    async def toggle_safesearch(
        device_id: str,
        request: Request,
        body: ToggleSafeSearchRequest,
        parent: ParentUser = Depends(require_parent),
        db: Session = Depends(get_db),
    ) -> ToggleSafeSearchResponse:
        device = get_owned_device_or_404(db, device_id, parent)
        old_ss = bool(device.safe_search_enabled)
        device.safe_search_enabled = body.enabled
        device.policy_version += 1
        record_audit_log(
            db,
            device_id=device.id,
            actor=parent.username,
            actor_ip=_client_ip(request),
            action="safesearch_toggled",
            old_value={"safeSearchEnabled": old_ss},
            new_value={"safeSearchEnabled": bool(device.safe_search_enabled)},
            details={
                "enabled": device.safe_search_enabled,
                "summary": (
                    "Bật SafeSearch & YouTube Hạn chế."
                    if device.safe_search_enabled
                    else "Tắt SafeSearch & YouTube Hạn chế."
                ),
                "policyVersion": device.policy_version,
            },
        )
        db.commit()

        await ws_hub.broadcast_to_parents(
            device.id,
            "rule:updated",
            {"safeSearchEnabled": device.safe_search_enabled},
        )
        await ws_hub.broadcast_to_agent(
            device.id,
            "policy:updated",
            {"policyVersion": device.policy_version},
        )
        return ToggleSafeSearchResponse(
            safeSearchEnabled=device.safe_search_enabled
        )

    @app.get("/api/v1/domain-catalog")
    def get_domain_catalog() -> dict[str, Any]:
        return {
            "totalCount": len(DOMAIN_CLASSIFICATION_TABLE),
            "categories": [
                {
                    "id": spec.id,
                    "name": spec.name,
                    "description": spec.description,
                }
                for spec in WEB_CATEGORIES_6
            ],
            "ageDefaults": AGE_TIER_WEB_DEFAULTS,
            "entries": DOMAIN_CLASSIFICATION_TABLE,
        }

    @app.post(
        "/api/v1/devices/{device_id}/web-categories/preset",
        response_model=list[WebCategoryRuleSchema],
    )
    async def apply_web_category_preset(
        device_id: str,
        request: Request,
        body: dict[str, Any],
        parent: ParentUser = Depends(require_parent),
        db: Session = Depends(get_db),
    ) -> list[WebCategoryRuleSchema]:
        device = get_owned_device_or_404(db, device_id, parent)
        old_cats = {c.id: c.policy.value for c in serialize_web_categories(device)}

        tier = str(body.get("ageTier") or device.age_tier or "9-11")
        preset_rows = get_default_web_categories_for_age(tier)
        db.query(DeviceWebCategory).filter(
            DeviceWebCategory.device_id == device.id
        ).delete()
        for row in preset_rows:
            db.add(
                DeviceWebCategory(
                    device_id=device.id,
                    category_id=str(row["id"]),
                    name=str(row["name"]),
                    policy=str(row["policy"]),
                    reason=row["reason"],
                )
            )
        device.policy_version += 1
        record_audit_log(
            db,
            device_id=device.id,
            actor=parent.username,
            actor_ip=_client_ip(request),
            action="web_category_preset_applied",
            old_value=old_cats,
            new_value={str(r["id"]): str(r["policy"]) for r in preset_rows},
            details={
                "ageTier": tier,
                "summary": f"Áp dụng bộ lọc web 6 nhóm mặc định cho lứa tuổi {tier}.",
                "policyVersion": device.policy_version,
            },
        )
        db.commit()
        db.expire(device, ["web_categories"])
        db.refresh(device)

        cats_payload = serialize_web_categories(device)
        await ws_hub.broadcast_to_parents(
            device.id,
            "rule:updated",
            {"webCategories": [c.model_dump() for c in cats_payload]},
        )
        await ws_hub.broadcast_to_agent(
            device.id,
            "policy:updated",
            {"policyVersion": device.policy_version},
        )
        return cats_payload

    @app.get("/api/v1/devices/{device_id}/domain-catalog")
    def get_device_domain_catalog(
        device_id: str,
        parent: ParentUser = Depends(require_parent),
        db: Session = Depends(get_db),
    ) -> dict[str, Any]:
        device = get_owned_device_or_404(db, device_id, parent)
        overrides = [o.model_dump() for o in load_domain_catalog_overrides(device)]
        entries = resolve_domain_catalog_entries(overrides)
        return {
            "totalCount": len(entries),
            "overrideCount": len(overrides),
            "categories": [
                {
                    "id": spec.id,
                    "name": spec.name,
                    "description": spec.description,
                }
                for spec in WEB_CATEGORIES_6
            ],
            "ageDefaults": AGE_TIER_WEB_DEFAULTS,
            "entries": entries,
        }

    def _validate_clean_domain_or_400(raw_domain: str) -> str:
        clean = normalize_domain(raw_domain)
        if not clean or "." not in clean or any(ch.isspace() for ch in clean):
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Tên miền không hợp lệ (VD: example.com).",
            )
        return clean

    async def _commit_domain_catalog_overrides(
        db: Session,
        device: Device,
        overrides_list: list[DomainCatalogRuleOverrideSchema],
        *,
        actor: str,
        actor_ip: str | None,
        action: str,
        summary: str,
        old_value: Any,
        new_value: Any,
    ) -> OgkStateSnapshotSchema:
        save_domain_catalog_overrides(device, overrides_list)
        device.policy_version += 1
        record_audit_log(
            db,
            device_id=device.id,
            actor=actor,
            actor_ip=actor_ip,
            action=action,
            old_value=old_value,
            new_value=new_value,
            details={
                "summary": summary,
                "policyVersion": device.policy_version,
            },
        )
        db.commit()
        db.refresh(device)
        snapshot = build_state_snapshot(db, device, cfg, ws_hub=ws_hub)
        await ws_hub.broadcast_to_parents(
            device.id,
            "device:snapshot",
            snapshot.model_dump(),
        )
        await ws_hub.broadcast_to_agent(
            device.id,
            "policy:updated",
            {"policyVersion": device.policy_version},
        )
        return snapshot

    @app.post(
        "/api/v1/devices/{device_id}/domain-catalog/entries",
        response_model=OgkStateSnapshotSchema,
    )
    async def add_device_domain_catalog_entry(
        device_id: str,
        request: Request,
        body: UpsertDomainCatalogEntryBody,
        parent: ParentUser = Depends(require_parent),
        db: Session = Depends(get_db),
    ) -> OgkStateSnapshotSchema:
        device = get_owned_device_or_404(db, device_id, parent)
        clean_domain = _validate_clean_domain_or_400(body.domain)
        overrides_map = {
            o.domain: o for o in load_domain_catalog_overrides(device)
        }
        existing_ov = overrides_map.get(clean_domain)
        built_in_row = DOMAIN_CATEGORY_LOOKUP.get(clean_domain)
        old_cat = (
            existing_ov.categoryId
            if existing_ov is not None and not existing_ov.deleted
            else (built_in_row["categoryId"] if built_in_row else None)
        )
        cleaned_note = body.note.strip()
        if not cleaned_note and built_in_row:
            cleaned_note = str(built_in_row.get("note") or "")
        overrides_map[clean_domain] = DomainCatalogRuleOverrideSchema(
            domain=clean_domain,
            categoryId=body.categoryId,
            note=cleaned_note,
            deleted=False,
        )
        cat_label = WEB_CATEGORY_BY_ID[body.categoryId].name
        action_verb = "Cập nhật" if old_cat is not None else "Thêm"
        return await _commit_domain_catalog_overrides(
            db,
            device,
            list(overrides_map.values()),
            actor=parent.username,
            actor_ip=_client_ip(request),
            action=(
                "domain_catalog_entry_updated"
                if old_cat is not None
                else "domain_catalog_entry_added"
            ),
            summary=f"{action_verb} tên miền {clean_domain} vào nhóm “{cat_label}” và áp dụng luật lọc ngay.",
            old_value={"domain": clean_domain, "categoryId": old_cat} if old_cat else None,
            new_value={"domain": clean_domain, "categoryId": body.categoryId},
        )

    @app.patch(
        "/api/v1/devices/{device_id}/domain-catalog/entries",
        response_model=OgkStateSnapshotSchema,
    )
    async def update_device_domain_catalog_entry(
        device_id: str,
        request: Request,
        body: UpsertDomainCatalogEntryBody,
        parent: ParentUser = Depends(require_parent),
        db: Session = Depends(get_db),
    ) -> OgkStateSnapshotSchema:
        device = get_owned_device_or_404(db, device_id, parent)
        clean_domain = _validate_clean_domain_or_400(body.domain)
        orig_domain = _validate_clean_domain_or_400(
            body.originalDomain or body.domain
        )
        overrides_map = {
            o.domain: o for o in load_domain_catalog_overrides(device)
        }
        old_cat = (
            overrides_map[orig_domain].categoryId
            if orig_domain in overrides_map
            else DOMAIN_CATEGORY_LOOKUP.get(orig_domain, {}).get("categoryId")
        )
        if orig_domain != clean_domain:
            if orig_domain in DOMAIN_CATEGORY_LOOKUP:
                overrides_map[orig_domain] = DomainCatalogRuleOverrideSchema(
                    domain=orig_domain,
                    categoryId=DOMAIN_CATEGORY_LOOKUP[orig_domain]["categoryId"],  # type: ignore[arg-type]
                    note="",
                    deleted=True,
                )
            else:
                overrides_map.pop(orig_domain, None)

        overrides_map[clean_domain] = DomainCatalogRuleOverrideSchema(
            domain=clean_domain,
            categoryId=body.categoryId,
            note=body.note.strip(),
            deleted=False,
        )
        cat_label = WEB_CATEGORY_BY_ID[body.categoryId].name
        return await _commit_domain_catalog_overrides(
            db,
            device,
            list(overrides_map.values()),
            actor=parent.username,
            actor_ip=_client_ip(request),
            action="domain_catalog_entry_updated",
            summary=f"Cập nhật tên miền {clean_domain} → nhóm “{cat_label}”.",
            old_value={"domain": orig_domain, "categoryId": old_cat},
            new_value={"domain": clean_domain, "categoryId": body.categoryId},
        )

    @app.delete(
        "/api/v1/devices/{device_id}/domain-catalog/entries",
        response_model=OgkStateSnapshotSchema,
    )
    async def delete_device_domain_catalog_entry(
        device_id: str,
        request: Request,
        domain: str = Query(..., min_length=1, max_length=255),
        parent: ParentUser = Depends(require_parent),
        db: Session = Depends(get_db),
    ) -> OgkStateSnapshotSchema:
        device = get_owned_device_or_404(db, device_id, parent)
        clean_domain = _validate_clean_domain_or_400(domain)
        overrides_map = {
            o.domain: o for o in load_domain_catalog_overrides(device)
        }
        if clean_domain in DOMAIN_CATEGORY_LOOKUP:
            overrides_map[clean_domain] = DomainCatalogRuleOverrideSchema(
                domain=clean_domain,
                categoryId=DOMAIN_CATEGORY_LOOKUP[clean_domain]["categoryId"],  # type: ignore[arg-type]
                note="",
                deleted=True,
            )
        elif clean_domain in overrides_map:
            overrides_map.pop(clean_domain, None)
        else:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail="Không tìm thấy tên miền cần xóa trong bảng phân loại.",
            )

        return await _commit_domain_catalog_overrides(
            db,
            device,
            list(overrides_map.values()),
            actor=parent.username,
            actor_ip=_client_ip(request),
            action="domain_catalog_entry_deleted",
            summary=f"Xóa tên miền {clean_domain} khỏi bảng phân loại.",
            old_value={"domain": clean_domain},
            new_value={"deleted": True},
        )

    @app.post(
        "/api/v1/devices/{device_id}/domain-catalog/reset",
        response_model=OgkStateSnapshotSchema,
    )
    async def reset_device_domain_catalog(
        device_id: str,
        request: Request,
        parent: ParentUser = Depends(require_parent),
        db: Session = Depends(get_db),
    ) -> OgkStateSnapshotSchema:
        device = get_owned_device_or_404(db, device_id, parent)
        return await _commit_domain_catalog_overrides(
            db,
            device,
            [],
            actor=parent.username,
            actor_ip=_client_ip(request),
            action="domain_catalog_reset",
            summary="Khôi phục bảng phân loại tên miền 6 nhóm về mặc định.",
            old_value={"overrideCount": len(load_domain_catalog_overrides(device))},
            new_value={"overrideCount": 0},
        )

    @app.get(
        "/api/v1/devices/{device_id}/dns/benchmark-dataset",
        response_model=BenchmarkDatasetConfigSchema,
    )
    def get_device_benchmark_dataset(
        device_id: str,
        parent: ParentUser = Depends(require_parent),
        db: Session = Depends(get_db),
    ) -> BenchmarkDatasetConfigSchema:
        device = get_owned_device_or_404(db, device_id, parent)
        return load_benchmark_dataset_config(device)

    @app.put(
        "/api/v1/devices/{device_id}/dns/benchmark-dataset",
        response_model=OgkStateSnapshotSchema,
    )
    async def update_device_benchmark_dataset(
        device_id: str,
        request: Request,
        body: UpdateBenchmarkDatasetBody,
        parent: ParentUser = Depends(require_parent),
        db: Session = Depends(get_db),
    ) -> OgkStateSnapshotSchema:
        device = get_owned_device_or_404(db, device_id, parent)
        if body.resetToDefault:
            save_benchmark_dataset_config(device, None)
            next_cfg = default_benchmark_dataset_config()
            summary = "Khôi phục bộ dữ liệu kiểm thử lọc web 6 nhóm & 50/20 về mặc định."
        else:
            current = load_benchmark_dataset_config(device)
            groups = dict(current.suggestedGroups)
            if body.suggestedGroups is not None:
                for gid, domains in body.suggestedGroups.items():
                    cleaned: list[str] = []
                    seen: set[str] = set()
                    for raw_d in domains:
                        nd = normalize_domain(raw_d)
                        if nd and "." in nd and nd not in seen:
                            seen.add(nd)
                            cleaned.append(nd)
                    groups[gid] = cleaned

            def _sanitize_list(raw_list: list[str] | None, fallback: list[str]) -> list[str]:
                if raw_list is None:
                    return list(fallback)
                cleaned: list[str] = []
                seen: set[str] = set()
                for raw_d in raw_list:
                    nd = normalize_domain(raw_d)
                    if nd and "." in nd and nd not in seen:
                        seen.add(nd)
                        cleaned.append(nd)
                return cleaned

            next_cfg = BenchmarkDatasetConfigSchema(
                suggestedGroups=groups,
                block50Domains=_sanitize_list(body.block50Domains, current.block50Domains),
                edu20Domains=_sanitize_list(body.edu20Domains, current.edu20Domains),
            )
            save_benchmark_dataset_config(device, next_cfg)
            total_suggested = sum(len(v) for v in next_cfg.suggestedGroups.values())
            summary = (
                f"Cập nhật bộ dữ liệu kiểm thử ({total_suggested} mục 6 nhóm, "
                f"{len(next_cfg.block50Domains)}/{len(next_cfg.edu20Domains)} kiểm chuẩn)."
            )

        record_audit_log(
            db,
            device_id=device.id,
            actor=parent.username,
            actor_ip=_client_ip(request),
            action="benchmark_dataset_updated",
            old_value=None,
            new_value={
                "suggestedTotal": sum(len(v) for v in next_cfg.suggestedGroups.values()),
                "block50Count": len(next_cfg.block50Domains),
                "edu20Count": len(next_cfg.edu20Domains),
            },
            details={"summary": summary},
        )
        db.commit()
        db.refresh(device)
        snapshot = build_state_snapshot(db, device, cfg, ws_hub=ws_hub)
        await ws_hub.broadcast_to_parents(
            device.id,
            "device:snapshot",
            snapshot.model_dump(),
        )
        return snapshot

    def _build_device_dns_evaluator(device: Device) -> LocalDnsProxyServer:
        cats = serialize_web_categories(device)
        pol_map = {c.id: c.policy.value for c in cats}
        overrides_list = load_domain_catalog_overrides(device)
        domain_cat_overrides, excluded_catalog_domains = extract_domain_override_maps(
            [o.model_dump() for o in overrides_list]
        )
        game_locked = False
        try:
            budgets = json.loads(getattr(device, "category_budgets_json", "[]") or "[]")
            for b in budgets:
                if b.get("category") == "Game" and b.get("locked"):
                    game_locked = True
        except Exception:
            pass
        return LocalDnsProxyServer(
            policy_provider=lambda: DnsPolicyConfig(
                age_tier=device.age_tier,
                safe_search_enabled=bool(device.safe_search_enabled),
                block_doh=True,
                game_budget_locked=game_locked,
                category_policies=pol_map,
                domain_category_overrides=domain_cat_overrides,
                excluded_catalog_domains=excluded_catalog_domains,
            )
        )

    @app.post("/api/v1/devices/{device_id}/dns/test")
    async def test_device_dns_filtering(
        device_id: str,
        body: DnsTestRequest,
        parent: ParentUser = Depends(require_parent),
        db: Session = Depends(get_db),
    ) -> dict[str, Any]:
        device = get_owned_device_or_404(db, device_id, parent)
        qtype_map = {"A": DNS_TYPE_A, "AAAA": DNS_TYPE_AAAA, "CNAME": DNS_TYPE_CNAME}
        qtype_int = qtype_map.get(body.qtype, DNS_TYPE_A)
        proxy = _build_device_dns_evaluator(device)
        return await proxy.resolve_wire_test_query(body.domain, qtype_int)

    @app.post("/api/v1/devices/{device_id}/dns/benchmark")
    def benchmark_device_dns_filtering(
        device_id: str,
        parent: ParentUser = Depends(require_parent),
        db: Session = Depends(get_db),
    ) -> dict[str, Any]:
        device = get_owned_device_or_404(db, device_id, parent)
        proxy = _build_device_dns_evaluator(device)
        custom_dataset = load_benchmark_dataset_config(device).model_dump()
        return proxy.run_benchmark(custom_dataset=custom_dataset)

    @app.post(
        "/api/v1/devices/{device_id}/requests/{request_id}",
        response_model=OgkStateSnapshotSchema,
    )
    async def resolve_child_request(
        device_id: str,
        request_id: str,
        request: Request,
        body: ResolveChildRequestBody,
        parent: ParentUser = Depends(require_parent),
        db: Session = Depends(get_db),
    ) -> OgkStateSnapshotSchema:
        device = get_owned_device_or_404(db, device_id, parent)

        req_row = (
            db.query(ChildRequestModel)
            .filter(
                ChildRequestModel.device_id == device.id,
                ChildRequestModel.id == request_id,
            )
            .first()
        )
        if not req_row:
            raise HTTPException(status_code=404, detail="Không tìm thấy yêu cầu.")

        old_status = req_row.status
        req_row.status = body.decision
        unlock_cmd: RemoteCommandModel | None = None
        if body.decision == "approved":
            if req_row.req_type == "extra_time" and req_row.minutes_delta:
                _, _, _, today_base = resolve_effective_limits(device)
                prev_limit = today_base + max(0, int(device.bonus_minutes))
                used_mins = int(device.used_minutes_today or 0)
                if device.limit_paused_today:
                    device.limit_paused_today = False
                delta = int(req_row.minutes_delta)
                if used_mins > prev_limit:
                    delta = (used_mins - prev_limit) + int(req_row.minutes_delta)
                device.bonus_minutes += delta
                device.entertainment_remaining += int(req_row.minutes_delta)
                device.grace_remaining_seconds = 0
                device.active_warning_level = None
                device.quota_locked = False
                reevaluate_device_quota_lock(device)
                device.policy_version += 1
            elif req_row.req_type == "open_app":
                title_lower = (req_row.title or "").lower()
                is_device_unlock = any(
                    kw in title_lower
                    for kw in (
                        "mở khóa thiết bị",
                        "mo khoa thiet bi",
                        "mở khóa máy",
                        "mo khoa may",
                        "unlock device",
                    )
                )
                if is_device_unlock:
                    unlock_cmd = apply_remote_command_to_device(
                        db,
                        device,
                        "unlock",
                        actor=parent.username,
                        actor_ip=_client_ip(request),
                        reason=req_row.reason or req_row.title,
                    )
                else:
                    matched_any = False
                    for app_rule in device.apps:
                        if app_rule.name.lower() in title_lower:
                            app_rule.enabled = True
                            app_rule.block_reason = None
                            app_rule.block_duration_label = None
                            app_rule.block_until = None
                            matched_any = True
                    for web_cat in device.web_categories:
                        if web_cat.name.lower() in title_lower:
                            web_cat.policy = "allow"
                            web_cat.reason = None
                            matched_any = True
                    if not matched_any and any(
                        kw in title_lower for kw in ("mở khóa", "mo khoa", "unlock")
                    ):
                        unlock_cmd = apply_remote_command_to_device(
                            db,
                            device,
                            "unlock",
                            actor=parent.username,
                            actor_ip=_client_ip(request),
                            reason=req_row.reason or req_row.title,
                        )
                    else:
                        if not matched_any:
                            puzzle = (
                                db.query(DeviceAppRule)
                                .filter(
                                    DeviceAppRule.device_id == device.id,
                                    DeviceAppRule.app_id == "app-puzzle",
                                )
                                .first()
                            )
                            if puzzle:
                                puzzle.enabled = True
                                puzzle.block_reason = None
                                puzzle.block_duration_label = None
                                puzzle.block_until = None
                        device.policy_version += 1
            else:
                device.policy_version += 1

        record_audit_log(
            db,
            device_id=device.id,
            actor=parent.username,
            actor_ip=_client_ip(request),
            action=f"child_request_{body.decision}",
            old_value={"status": old_status},
            new_value={"status": body.decision},
            details={"requestId": req_row.id, "title": req_row.title},
        )
        db.commit()
        db.refresh(device)

        if unlock_cmd is not None:
            notice_payload = RemoteCommandNoticeSchema(
                id=unlock_cmd.id,
                type="unlock",
                title=unlock_cmd.title,
                message=unlock_cmd.message,
                sentAt=unlock_cmd.sent_at,
            )
            agent_cmd_payload = {
                "id": unlock_cmd.id,
                "type": unlock_cmd.cmd_type,
                "title": unlock_cmd.title,
                "message": unlock_cmd.message,
                "sentAt": unlock_cmd.sent_at,
                "payload": {
                    "policyVersion": device.policy_version,
                    "bonusMinutes": device.bonus_minutes,
                    "lockedByParent": bool(device.locked_by_parent),
                    "limitPausedToday": bool(device.limit_paused_today),
                    "quotaLocked": bool(getattr(device, "quota_locked", False)),
                    "scheduleLocked": bool(getattr(device, "schedule_locked", False)),
                },
                "policyVersion": device.policy_version,
            }
            delivered, ack_data = await ws_hub.push_command_to_agent(
                device.id, agent_cmd_payload, wait_ack_seconds=2.0
            )
            if ack_data:
                unlock_cmd.status = "acked"
                unlock_cmd.acked_at = utc_now()
                db.commit()
            elif delivered:
                unlock_cmd.status = "dispatched"
                db.commit()
            await ws_hub.broadcast_to_parents(
                device.id, "remote:command", notice_payload.model_dump()
            )

        snapshot = build_state_snapshot(db, device, cfg, ws_hub=ws_hub)
        await ws_hub.broadcast_to_parents(
            device.id,
            "request:resolved",
            {"id": req_row.id, "status": req_row.status},
        )
        await ws_hub.broadcast_to_parents(
            device.id, "device:snapshot", snapshot.model_dump()
        )
        await ws_hub.broadcast_to_agent(
            device.id,
            "policy:updated",
            {"policyVersion": device.policy_version},
        )
        return snapshot

    @app.post(
        "/api/v1/devices/{device_id}/remote-commands",
        response_model=RemoteCommandNoticeSchema,
    )
    async def send_remote_command(
        device_id: str,
        request: Request,
        body: SendRemoteCommandBody,
        parent: ParentUser = Depends(require_parent),
        db: Session = Depends(get_db),
    ) -> RemoteCommandNoticeSchema:
        device = get_owned_device_or_404(db, device_id, parent)

        cmd = apply_remote_command_to_device(
            db,
            device,
            body.type,
            actor=parent.username,
            actor_ip=_client_ip(request),
            reason=body.reason,
            duration_label=body.durationLabel,
            duration_minutes=body.durationMinutes,
        )
        db.commit()
        db.refresh(device)

        notice_type = (
            cmd.cmd_type
            if cmd.cmd_type
            in (
                "break_15",
                "pause_today",
                "resume_today",
                "lock_now",
                "unlock",
                "add_minutes_15",
            )
            else "break_15"
        )
        notice_payload = RemoteCommandNoticeSchema(
            id=cmd.id,
            type=notice_type,  # type: ignore[arg-type]
            title=cmd.title,
            message=cmd.message,
            sentAt=cmd.sent_at,
        )

        # Push emergency command to Agent over WebSocket (< 5s latency target)
        agent_cmd_payload = {
            "id": cmd.id,
            "type": cmd.cmd_type,
            "title": cmd.title,
            "message": cmd.message,
            "sentAt": cmd.sent_at,
            "payload": {
                "policyVersion": device.policy_version,
                "bonusMinutes": device.bonus_minutes,
                "lockedByParent": bool(device.locked_by_parent),
                "limitPausedToday": bool(device.limit_paused_today),
                "quotaLocked": bool(getattr(device, "quota_locked", False)),
            },
            "policyVersion": device.policy_version,
        }
        delivered, ack_data = await ws_hub.push_command_to_agent(
            device.id, agent_cmd_payload, wait_ack_seconds=2.0
        )
        if ack_data:
            cmd.status = "acked"
            cmd.acked_at = utc_now()
            db.commit()
        elif delivered:
            cmd.status = "dispatched"
            db.commit()

        await ws_hub.broadcast_to_parents(
            device.id, "remote:command", notice_payload.model_dump()
        )
        snapshot = build_state_snapshot(db, device, cfg, ws_hub=ws_hub)
        await ws_hub.broadcast_to_parents(
            device.id, "device:snapshot", snapshot.model_dump()
        )
        return notice_payload

    def _apply_profile_and_tier_changes(
        device: Device,
        parent: ParentUser,
        db: Session,
        *,
        age_tier: str | None = None,
        title: str | None = None,
        weekday_limit_minutes: int | None = None,
        weekend_limit_minutes: int | None = None,
        bullets: list[str] | None = None,
        reset_to_default: bool = False,
        reset_usage_today: bool = False,
        child_name: str | None = None,
        child_age: int | None = None,
        device_name: str | None = None,
        note: str | None = None,
        actor_ip: str | None = None,
    ) -> None:
        prev_active, prev_wd, prev_we, _ = resolve_effective_limits(device)
        changes: list[str] = []
        before: dict[str, Any] = {}
        after: dict[str, Any] = {}

        target_tier = age_tier or device.age_tier
        tier_changed = age_tier is not None and age_tier != device.age_tier
        if tier_changed:
            before["ageTier"] = device.age_tier
            after["ageTier"] = target_tier
            device.age_tier = target_tier
            device.bonus_minutes = 0
            device.limit_paused_today = False

        overrides = load_custom_age_profiles(device)
        if reset_to_default:
            if target_tier in overrides:
                overrides.pop(target_tier, None)
            device.custom_age_profiles_json = (
                json.dumps(overrides, ensure_ascii=False) if overrides else None
            )
            device.weekday_limit_minutes = None
            device.weekend_limit_minutes = None
            changes.append(f"Khôi phục mặc định chế độ {target_tier} tuổi")
        elif (
            title is not None
            or weekday_limit_minutes is not None
            or weekend_limit_minutes is not None
            or bullets is not None
        ):
            profiles_before = resolve_device_age_profiles(device)
            base_opt = next(
                (p for p in profiles_before if p.id.value == target_tier),
                profiles_before[0],
            )
            tier_entry = dict(overrides.get(target_tier) or {})
            next_wd = (
                max(1, min(720, int(weekday_limit_minutes)))
                if weekday_limit_minutes is not None
                else base_opt.weekdayLimitMinutes
            )
            next_we = (
                max(1, min(720, int(weekend_limit_minutes)))
                if weekend_limit_minutes is not None
                else base_opt.weekendLimitMinutes
            )
            next_title = (
                title.strip() if title and title.strip() else base_opt.title
            )
            next_bullets = (
                [b.strip() for b in bullets if b.strip()]
                if bullets is not None
                else list(base_opt.bullets)
            )
            if not next_bullets:
                next_bullets = list(base_opt.bullets)

            tier_entry["title"] = next_title
            tier_entry["weekdayLimitMinutes"] = next_wd
            tier_entry["weekendLimitMinutes"] = next_we
            tier_entry["bullets"] = next_bullets
            overrides[target_tier] = tier_entry

            device.custom_age_profiles_json = json.dumps(overrides, ensure_ascii=False)
            device.weekday_limit_minutes = next_wd
            device.weekend_limit_minutes = next_we

            if next_wd != prev_wd or next_we != prev_we or tier_changed:
                before["weekdayLimitMinutes"] = prev_wd
                before["weekendLimitMinutes"] = prev_we
                after["weekdayLimitMinutes"] = next_wd
                after["weekendLimitMinutes"] = next_we
                changes.append(
                    f"Hạn mức: ngày thường {next_wd}p/ngày, cuối tuần {next_we}p/ngày"
                )
            if next_bullets != prev_active.bullets or next_title != prev_active.title:
                after["bullets"] = next_bullets
                changes.append(f"Cập nhật nội dung chính sách chế độ “{next_title}”")
        elif tier_changed:
            # Switching tier without overriding fields -> sync active weekday/weekend limits to that tier's config
            device.weekday_limit_minutes = None
            device.weekend_limit_minutes = None

        next_active, next_wd, next_we, _ = resolve_effective_limits(device)
        if tier_changed:
            changes.insert(
                0,
                f"Chế độ độ tuổi: {prev_active.title} ({prev_active.ageRange}) → {next_active.title} ({next_active.ageRange} · T2–T6 {next_wd}p, T7–CN {next_we}p)",
            )

        if reset_usage_today:
            device.used_minutes_today = 0
            device.quota_locked = False
            device.grace_remaining_seconds = 0
            device.active_warning_level = None
            device.category_usage_seconds_json = "{}"
            device.usage_reset_seq = int(getattr(device, "usage_reset_seq", 0)) + 1
            after["resetUsageToday"] = True
            changes.append("Đặt lại bộ đếm thời gian hôm nay về 0 phút")

        if child_name is not None:
            cleaned_name = child_name.strip()
            if cleaned_name and cleaned_name != device.child_name:
                before["childName"] = device.child_name
                after["childName"] = cleaned_name
                changes.append(f"Tên con: {device.child_name} → {cleaned_name}")
                device.child_name = cleaned_name

        if child_age is not None and child_age != device.child_age:
            before["childAge"] = device.child_age
            after["childAge"] = child_age
            changes.append(f"Tuổi: {device.child_age} → {child_age}")
            device.child_age = child_age

        if getattr(device, "child_id", None) and (child_name is not None or child_age is not None):
            child_row = (
                db.query(ChildProfileModel)
                .filter(ChildProfileModel.id == device.child_id)
                .first()
            )
            if child_row:
                child_row.name = device.child_name
                child_row.age = device.child_age
                child_row.age_tier = device.age_tier

        if device_name is not None:
            cleaned_dev = device_name.strip()
            if cleaned_dev and cleaned_dev != device.device_name:
                before["deviceName"] = device.device_name
                after["deviceName"] = cleaned_dev
                changes.append(
                    f"Tên thiết bị: {device.device_name} → {cleaned_dev}"
                )
                device.device_name = cleaned_dev

        reevaluate_device_quota_lock(device)

        cleaned_note = (note or "").strip()
        summary = (
            "; ".join(changes)
            if changes
            else f"Xác nhận chế độ {next_active.title} ({next_active.ageRange} · T2–T6 {next_wd}p, T7–CN {next_we}p)"
        )
        if cleaned_note:
            summary = f"{summary} — Ghi chú: {cleaned_note}"

        if changes or cleaned_note:
            device.consent_pending = True
            device.consent_change_summary = summary

        device.policy_version += 1
        record_audit_log(
            db,
            device_id=device.id,
            actor=parent.username,
            actor_ip=actor_ip,
            action="age_profile_updated" if age_tier is not None else "device_profile_updated",
            old_value=before or None,
            new_value=after or None,
            details={
                "summary": summary,
                "before": before,
                "after": after,
                "note": cleaned_note or None,
                "policyVersion": device.policy_version,
            },
        )

    @app.put(
        "/api/v1/devices/{device_id}/age-profile",
        response_model=OgkStateSnapshotSchema,
    )
    async def update_age_profile(
        device_id: str,
        request: Request,
        body: UpdateAgeProfileBody,
        parent: ParentUser = Depends(require_parent),
        db: Session = Depends(get_db),
    ) -> OgkStateSnapshotSchema:
        device = get_owned_device_or_404(db, device_id, parent)

        _apply_profile_and_tier_changes(
            device,
            parent,
            db,
            age_tier=body.ageTier.value,
            title=body.title,
            weekday_limit_minutes=body.weekdayLimitMinutes,
            weekend_limit_minutes=body.weekendLimitMinutes,
            bullets=body.bullets,
            reset_to_default=body.resetToDefault,
            reset_usage_today=body.resetUsageToday,
            child_name=body.childName,
            child_age=body.childAge,
            device_name=body.deviceName,
            note=body.note,
            actor_ip=_client_ip(request),
        )
        db.commit()
        db.refresh(device)

        snapshot = build_state_snapshot(db, device, cfg, ws_hub=ws_hub)
        await ws_hub.broadcast_to_parents(
            device.id, "device:snapshot", snapshot.model_dump()
        )
        await ws_hub.broadcast_to_agent(
            device.id,
            "policy:updated",
            {"policyVersion": device.policy_version},
        )
        return snapshot

    @app.patch(
        "/api/v1/devices/{device_id}/profile",
        response_model=OgkStateSnapshotSchema,
    )
    async def update_device_profile(
        device_id: str,
        request: Request,
        body: UpdateDeviceProfileBody,
        parent: ParentUser = Depends(require_parent),
        db: Session = Depends(get_db),
    ) -> OgkStateSnapshotSchema:
        device = get_owned_device_or_404(db, device_id, parent)

        _apply_profile_and_tier_changes(
            device,
            parent,
            db,
            age_tier=body.ageTier.value if body.ageTier else None,
            child_name=body.childName,
            child_age=body.childAge,
            device_name=body.deviceName,
            note=body.note,
            actor_ip=_client_ip(request),
        )
        db.commit()
        db.refresh(device)

        snapshot = build_state_snapshot(db, device, cfg, ws_hub=ws_hub)
        await ws_hub.broadcast_to_parents(
            device.id, "device:snapshot", snapshot.model_dump()
        )
        await ws_hub.broadcast_to_agent(
            device.id,
            "policy:updated",
            {"policyVersion": device.policy_version},
        )
        return snapshot

    @app.get(
        "/api/v1/devices/{device_id}/audit-logs",
        response_model=list[AuditLogEntrySchema],
    )
    def get_device_audit_logs(
        device_id: str,
        user: ParentUser = Depends(require_reader),
        db: Session = Depends(get_db),
    ) -> list[AuditLogEntrySchema]:
        device = get_owned_device_or_404(db, device_id, user)
        return serialize_audit_logs(db, device.id, limit=100)

    @app.put(
        "/api/v1/devices/{device_id}/schedule-matrix",
        response_model=OgkStateSnapshotSchema,
    )
    async def update_schedule_matrix(
        device_id: str,
        request: Request,
        body: UpdateScheduleMatrixBody,
        parent: ParentUser = Depends(require_parent),
        db: Session = Depends(get_db),
    ) -> OgkStateSnapshotSchema:
        device = get_owned_device_or_404(db, device_id, parent)

        prev_matrix = normalize_schedule_matrix(
            json.loads(device.schedule_matrix_json)
            if getattr(device, "schedule_matrix_json", None)
            else None
        )
        prev_allowed = sum(1 for row in prev_matrix for cell in row if cell)

        norm = normalize_schedule_matrix(body.scheduleMatrix)
        allowed_slots = sum(1 for row in norm for cell in row if cell)
        device.schedule_matrix_json = json.dumps(norm)
        now_local = utc_now().astimezone()
        current_day_idx = now_local.weekday()
        current_slot_idx = now_local.hour * 2 + (1 if now_local.minute >= 30 else 0)
        prev_current_allowed = bool(prev_matrix[current_day_idx][current_slot_idx])
        new_current_allowed = bool(norm[current_day_idx][current_slot_idx])
        note_lower = (body.note or "").strip().lower()
        if not new_current_allowed and (
            prev_current_allowed or "khóa khung" in note_lower
        ):
            device.limit_paused_today = False
            reevaluate_device_quota_lock(device, now_local)

        device.schedule_locked = (not new_current_allowed) and (
            not bool(device.limit_paused_today)
        )
        device.policy_version += 1
        summary = f"Cập nhật ma trận lịch tuần 7×48 ({allowed_slots}/336 ô 30 phút cho phép)"
        if body.note and body.note.strip():
            summary = f"{summary} — {body.note.strip()}"
        device.consent_pending = True
        device.consent_change_summary = summary

        record_audit_log(
            db,
            device_id=device.id,
            actor=parent.username,
            actor_ip=_client_ip(request),
            action="schedule_matrix_updated",
            old_value={"allowedSlots": prev_allowed},
            new_value={"allowedSlots": allowed_slots},
            details={
                "summary": summary,
                "allowedSlots": allowed_slots,
                "policyVersion": device.policy_version,
            },
        )
        db.commit()
        db.refresh(device)

        snapshot = build_state_snapshot(db, device, cfg, ws_hub=ws_hub)
        await ws_hub.broadcast_to_parents(
            device.id, "device:snapshot", snapshot.model_dump()
        )
        await ws_hub.broadcast_to_agent(
            device.id,
            "policy:updated",
            {"policyVersion": device.policy_version},
        )
        return snapshot

    @app.put(
        "/api/v1/devices/{device_id}/category-budgets",
        response_model=OgkStateSnapshotSchema,
    )
    async def update_category_budgets(
        device_id: str,
        request: Request,
        body: UpdateCategoryBudgetsBody,
        parent: ParentUser = Depends(require_parent),
        db: Session = Depends(get_db),
    ) -> OgkStateSnapshotSchema:
        device = get_owned_device_or_404(db, device_id, parent)

        old_budgets = (
            json.loads(device.category_budgets_json)
            if getattr(device, "category_budgets_json", None)
            else {}
        )
        budget_map = {
            item.category: item.dailyLimitMinutes for item in body.budgets
        }
        device.category_budgets_json = json.dumps(budget_map, ensure_ascii=False)
        device.policy_version += 1
        desc_parts = [
            f"{k}: {'Không giới hạn' if v is None else f'{v}p'}"
            for k, v in budget_map.items()
        ]
        summary = "Ngân sách nhóm ứng dụng: " + ", ".join(desc_parts)
        device.consent_pending = True
        device.consent_change_summary = summary

        record_audit_log(
            db,
            device_id=device.id,
            actor=parent.username,
            actor_ip=_client_ip(request),
            action="category_budgets_updated",
            old_value=old_budgets,
            new_value=budget_map,
            details={
                "summary": summary,
                "budgets": budget_map,
                "policyVersion": device.policy_version,
            },
        )
        db.commit()
        db.refresh(device)

        snapshot = build_state_snapshot(db, device, cfg, ws_hub=ws_hub)
        await ws_hub.broadcast_to_parents(
            device.id, "device:snapshot", snapshot.model_dump()
        )
        await ws_hub.broadcast_to_agent(
            device.id,
            "policy:updated",
            {"policyVersion": device.policy_version},
        )
        return snapshot

    @app.post(
        "/api/v1/devices/{device_id}/tasks",
        response_model=OgkStateSnapshotSchema,
    )
    async def create_task_reward(
        device_id: str,
        request: Request,
        body: CreateTaskRewardBody,
        parent: ParentUser = Depends(require_parent),
        db: Session = Depends(get_db),
    ) -> OgkStateSnapshotSchema:
        device = get_owned_device_or_404(db, device_id, parent)

        task = TaskRewardModel(
            id=f"task-{uuid.uuid4().hex[:10]}",
            device_id=device.id,
            title=body.title.strip(),
            description=body.description.strip(),
            reward_minutes=int(body.rewardMinutes),
            status="assigned",
        )
        db.add(task)
        device.policy_version += 1
        record_audit_log(
            db,
            device_id=device.id,
            actor=parent.username,
            actor_ip=_client_ip(request),
            action="task_reward_created",
            new_value={"title": task.title, "rewardMinutes": task.reward_minutes},
            details={
                "taskId": task.id,
                "title": task.title,
                "rewardMinutes": task.reward_minutes,
                "summary": f"Giao nhiệm vụ “{task.title}” (+{task.reward_minutes} phút khi hoàn thành).",
            },
        )
        db.commit()
        db.refresh(device)

        snapshot = build_state_snapshot(db, device, cfg, ws_hub=ws_hub)
        await ws_hub.broadcast_to_parents(
            device.id, "device:snapshot", snapshot.model_dump()
        )
        await ws_hub.broadcast_to_agent(
            device.id,
            "policy:updated",
            {"policyVersion": device.policy_version},
        )
        return snapshot

    @app.patch(
        "/api/v1/devices/{device_id}/tasks/{task_id}/review",
        response_model=OgkStateSnapshotSchema,
    )
    async def review_task_reward(
        device_id: str,
        task_id: str,
        request: Request,
        body: ReviewTaskRewardBody,
        parent: ParentUser = Depends(require_parent),
        db: Session = Depends(get_db),
    ) -> OgkStateSnapshotSchema:
        device = get_owned_device_or_404(db, device_id, parent)

        task = (
            db.query(TaskRewardModel)
            .filter(
                TaskRewardModel.id == task_id,
                TaskRewardModel.device_id == device.id,
            )
            .first()
        )
        if not task:
            raise HTTPException(status_code=404, detail="Không tìm thấy nhiệm vụ.")
        if task.status == "approved":
            return build_state_snapshot(db, device, cfg, ws_hub=ws_hub)

        old_task_status = task.status
        task.status = body.decision
        if body.decision == "approved":
            task.approved_at = utc_now()
            device.bonus_minutes += int(task.reward_minutes)
            device.entertainment_remaining += int(task.reward_minutes)
            device.grace_remaining_seconds = 0
            reevaluate_device_quota_lock(device)
            record_audit_log(
                db,
                device_id=device.id,
                actor=parent.username,
                actor_ip=_client_ip(request),
                action="task_reward_approved",
                old_value={"status": old_task_status},
                new_value={"status": "approved", "bonusDelta": int(task.reward_minutes)},
                details={
                    "taskId": task.id,
                    "title": task.title,
                    "rewardMinutes": task.reward_minutes,
                    "summary": f"Duyệt nhiệm vụ “{task.title}” — thưởng +{task.reward_minutes} phút sử dụng.",
                },
            )
        else:
            record_audit_log(
                db,
                device_id=device.id,
                actor=parent.username,
                actor_ip=_client_ip(request),
                action="task_reward_rejected",
                old_value={"status": old_task_status},
                new_value={"status": "rejected"},
                details={
                    "taskId": task.id,
                    "title": task.title,
                    "summary": f"Nhắc con làm lại nhiệm vụ “{task.title}” trước khi cộng giờ.",
                },
            )

        device.policy_version += 1
        db.commit()
        db.refresh(device)

        snapshot = build_state_snapshot(db, device, cfg, ws_hub=ws_hub)
        await ws_hub.broadcast_to_parents(
            device.id, "device:snapshot", snapshot.model_dump()
        )
        await ws_hub.broadcast_to_agent(
            device.id,
            "policy:updated",
            {"policyVersion": device.policy_version},
        )
        return snapshot

    @app.delete(
        "/api/v1/devices/{device_id}/tasks/{task_id}",
        response_model=OgkStateSnapshotSchema,
    )
    async def delete_task_reward(
        device_id: str,
        task_id: str,
        request: Request,
        parent: ParentUser = Depends(require_parent),
        db: Session = Depends(get_db),
    ) -> OgkStateSnapshotSchema:
        device = get_owned_device_or_404(db, device_id, parent)
        task = (
            db.query(TaskRewardModel)
            .filter(
                TaskRewardModel.id == task_id,
                TaskRewardModel.device_id == device.id,
            )
            .first()
        )
        if not task:
            raise HTTPException(status_code=404, detail="Không tìm thấy nhiệm vụ.")
        record_audit_log(
            db,
            device_id=device.id,
            actor=parent.username,
            actor_ip=_client_ip(request),
            action="task_reward_deleted",
            old_value={"title": task.title},
            new_value=None,
            details={"taskId": task.id, "summary": f"Xóa nhiệm vụ “{task.title}”."},
        )
        db.delete(task)
        device.policy_version += 1
        db.commit()
        db.refresh(device)
        snapshot = build_state_snapshot(db, device, cfg, ws_hub=ws_hub)
        await ws_hub.broadcast_to_parents(
            device.id, "device:snapshot", snapshot.model_dump()
        )
        await ws_hub.broadcast_to_agent(
            device.id,
            "policy:updated",
            {"policyVersion": device.policy_version},
        )
        return snapshot

    # === 4. Agent <-> OGK-Server Sync Protocol (Heartbeat 60s, Policy, Batch Idempotency) ===

    @app.post("/api/v1/agent-sync/heartbeat", response_model=HeartbeatResponse)
    async def agent_heartbeat(
        body: HeartbeatRequest,
        device: Device = Depends(require_agent_device),
        db: Session = Depends(get_db),
    ) -> HeartbeatResponse:
        if body.deviceId != device.id:
            raise HTTPException(status_code=403, detail="Device ID không khớp token.")

        now = utc_now()
        device.online = True
        device.last_seen_at = now
        prev_quota_locked = bool(getattr(device, "quota_locked", False))
        prev_schedule_locked = bool(getattr(device, "schedule_locked", False))
        prev_tamper = int(getattr(device, "clock_tamper_count", 0) or 0)
        prev_grace = int(getattr(device, "grace_remaining_seconds", 0) or 0)
        prev_used = int(device.used_minutes_today)
        if body.policyVersion == device.policy_version or int(getattr(device, "usage_reset_seq", 0)) == 0:
            device.used_minutes_today = max(
                device.used_minutes_today, body.usedMinutesToday
            )
        if body.policyVersion == device.policy_version:
            device.quota_locked = bool(body.quotaLocked)
            reevaluate_device_quota_lock(device)
            device.grace_remaining_seconds = max(0, int(body.graceRemainingSeconds or 0))
            device.active_warning_level = body.activeWarningLevel
        device.entertainment_remaining = body.entertainmentRemaining
        device.grace_expired = body.graceExpired
        device.schedule_locked = bool(body.scheduleLocked)
        device.is_idle_paused = bool(body.isIdlePaused)
        device.idle_seconds = max(0, int(body.idleSeconds or 0))
        device.active_category = body.activeCategory
        if body.clockTamperCount > prev_tamper:
            device.clock_tamper_count = body.clockTamperCount
            if body.lastClockTamperMessage:
                device.last_clock_tamper_message = body.lastClockTamperMessage
        if body.categoryUsageSeconds:
            device.category_usage_seconds_json = json.dumps(
                body.categoryUsageSeconds, ensure_ascii=False
            )
        prev_dns_stats_raw = getattr(device, "dns_stats_json", None)
        dns_stats_changed = False
        if body.dnsStats is not None:
            new_dns_stats_raw = body.dnsStats.model_dump_json()
            if new_dns_stats_raw != prev_dns_stats_raw:
                device.dns_stats_json = new_dns_stats_raw
                dns_stats_changed = True

        pending_rows = (
            db.query(RemoteCommandModel)
            .filter(
                RemoteCommandModel.device_id == device.id,
                RemoteCommandModel.status.in_(["pending", "dispatched"]),
            )
            .order_by(RemoteCommandModel.created_at.asc())
            .all()
        )
        pending_commands = [
            PendingCommandSchema(
                id=c.id,
                type=c.cmd_type,  # type: ignore[arg-type]
                title=c.title,
                message=c.message,
                sentAt=c.sent_at,
                payload={
                    "policyVersion": device.policy_version,
                    "bonusMinutes": device.bonus_minutes,
                    "lockedByParent": bool(device.locked_by_parent),
                    "limitPausedToday": bool(device.limit_paused_today),
                    "quotaLocked": bool(getattr(device, "quota_locked", False)),
                },
            )
            for c in pending_rows
        ]
        for row in pending_rows:
            if row.status == "pending":
                row.status = "dispatched"

        apps_changed = sync_discovered_apps_for_device(db, device, body.discoveredApps)

        db.commit()

        await ws_hub.broadcast_to_parents(
            device.id,
            "agent:status",
            {
                "deviceId": device.id,
                "online": True,
                "lastSeenAt": "Vừa xong",
            },
        )
        if apps_changed:
            apps_payload = serialize_apps(device)
            await ws_hub.broadcast_to_parents(
                device.id,
                "rule:updated",
                {"apps": [a.model_dump() for a in apps_payload]},
            )
        if (
            apps_changed
            or dns_stats_changed
            or prev_quota_locked != bool(device.quota_locked)
            or prev_schedule_locked != bool(device.schedule_locked)
            or prev_tamper != int(device.clock_tamper_count or 0)
            or prev_grace != int(device.grace_remaining_seconds or 0)
            or prev_used != int(device.used_minutes_today)
        ):
            snapshot = build_state_snapshot(db, device, cfg, ws_hub=ws_hub)
            await ws_hub.broadcast_to_parents(
                device.id, "device:snapshot", snapshot.model_dump()
            )

        return HeartbeatResponse(
            serverTime=utc_iso(now),
            latestPolicyVersion=device.policy_version,
            policyOutdated=body.policyVersion != device.policy_version,
            pendingCommands=pending_commands,
        )

    @app.get("/api/v1/agent-sync/policy", response_model=PolicyBundleSchema)
    def get_agent_policy(
        device: Device = Depends(require_agent_device),
        db: Session = Depends(get_db),
    ) -> PolicyBundleSchema:
        return build_policy_bundle(device, cfg, db=db)

    @app.get("/api/v1/agent-sync/reports", response_model=AgentReportSyncSchema)
    def get_agent_reports_sync(
        device: Device = Depends(require_agent_device),
        db: Session = Depends(get_db),
    ) -> AgentReportSyncSchema:
        weekly_usage, reports = build_weekly_usage_and_reports(db, device)
        audit_logs = serialize_audit_logs(db, device.id, limit=50)
        _, _, _, base_limit = resolve_effective_limits(device)
        return AgentReportSyncSchema(
            deviceId=device.id,
            childId=getattr(device, "child_id", None) or "",
            usedMinutesToday=device.used_minutes_today,
            dailyLimitMinutes=base_limit + device.bonus_minutes,
            entertainmentRemaining=device.entertainment_remaining,
            weeklyUsage=weekly_usage,
            reports=reports,
            auditLogs=audit_logs,
            consentDate=device.consent_date,
            consentPending=bool(device.consent_pending),
            consentChangeSummary=device.consent_change_summary,
            consentAcknowledgedAt=device.consent_acknowledged_at,
        )

    @app.post("/api/v1/agent-sync/consent", response_model=AgentReportSyncSchema)
    async def acknowledge_child_consent_from_agent(
        request: Request,
        body: AcknowledgeConsentBody,
        device: Device = Depends(require_agent_device),
        db: Session = Depends(get_db),
    ) -> AgentReportSyncSchema:
        now = utc_now()
        local_now = now.astimezone()
        date_str = local_now.strftime("%d/%m/%Y")
        ack_str = local_now.strftime("%H:%M · %d/%m/%Y")

        was_pending = bool(device.consent_pending)
        prev_ack_at = device.consent_acknowledged_at
        change_summary = device.consent_change_summary
        device.consent_pending = False
        device.consent_date = date_str
        device.consent_acknowledged_at = ack_str

        if was_pending or not prev_ack_at:
            record_audit_log(
                db,
                device_id=device.id,
                actor=f"Bé {device.child_name}",
                actor_ip=_client_ip(request),
                action="child_consent_acknowledged",
                old_value={"consentPending": was_pending},
                new_value={"consentPending": False, "acknowledgedAt": ack_str},
                details={
                    "summary": (
                        f"Bé {device.child_name} đã xem thay đổi ({change_summary}) và đồng thuận."
                        if change_summary
                        else f"Bé {device.child_name} đã xác nhận đồng thuận chế độ hiện tại."
                    ),
                    "changeSummary": change_summary,
                    "note": (body.note or "").strip() or None,
                    "policyVersion": body.policyVersion or device.policy_version,
                    "consentDate": date_str,
                    "acknowledgedAt": ack_str,
                },
            )
        db.commit()
        db.refresh(device)

        snapshot = build_state_snapshot(db, device, cfg, ws_hub=ws_hub)
        await ws_hub.broadcast_to_parents(
            device.id, "device:snapshot", snapshot.model_dump()
        )

        weekly_usage, reports = build_weekly_usage_and_reports(db, device)
        audit_logs = serialize_audit_logs(db, device.id, limit=50)
        _, _, _, base_limit = resolve_effective_limits(device)
        return AgentReportSyncSchema(
            deviceId=device.id,
            childId=getattr(device, "child_id", None) or "",
            usedMinutesToday=device.used_minutes_today,
            dailyLimitMinutes=base_limit + device.bonus_minutes,
            entertainmentRemaining=device.entertainment_remaining,
            weeklyUsage=weekly_usage,
            reports=reports,
            auditLogs=audit_logs,
            consentDate=device.consent_date,
            consentPending=bool(device.consent_pending),
            consentChangeSummary=device.consent_change_summary,
            consentAcknowledgedAt=device.consent_acknowledged_at,
        )

    @app.post("/api/v1/agent-sync/events/batch", response_model=BatchSyncResponse)
    async def sync_agent_events_batch(
        body: BatchSyncRequest,
        device: Device = Depends(require_agent_device),
        db: Session = Depends(get_db),
    ) -> BatchSyncResponse:
        if body.deviceId != device.id:
            raise HTTPException(status_code=403, detail="Device ID không khớp token.")
        result = ingest_telemetry_batch(db, device, body)

        weekly_usage, reports = build_weekly_usage_and_reports(db, device)
        _, _, _, base_limit = resolve_effective_limits(device)
        await ws_hub.broadcast_to_parents(
            device.id,
            "usage:updated",
            {
                "usedMinutesToday": device.used_minutes_today,
                "dailyLimitMinutes": base_limit + device.bonus_minutes,
                "entertainmentRemaining": device.entertainment_remaining,
                "weeklyUsage": [d.model_dump() for d in weekly_usage],
            },
        )
        await ws_hub.broadcast_to_parents(
            device.id,
            "report:updated",
            reports.model_dump(),
        )
        await ws_hub.broadcast_to_agent(
            device.id,
            "report:updated",
            {"usedMinutesToday": device.used_minutes_today},
        )
        if any(
            e.eventType
            in (
                "quota_locked",
                "quota_unlocked",
                "clock_tamper_detected",
                "schedule_locked",
                "schedule_unlocked",
                "category_locked",
                "grace_started",
                "grace_expired",
                "app_blocked",
                "process_renamed_detected",
                "web_blocked",
                "safesearch_enforced",
            )
            for e in body.events
        ) or any(
            a.type in ("blocked_app", "blocked_domain", "locked")
            for a in body.activityEvents
        ):
            snap = build_state_snapshot(db, device, cfg, ws_hub=ws_hub)
            await ws_hub.broadcast_to_parents(
                device.id, "device:snapshot", snap.model_dump()
            )
        return result

    @app.post(
        "/api/v1/agent-sync/tasks/{task_id}/complete",
        response_model=TaskRewardSchema,
    )
    async def agent_complete_task(
        task_id: str,
        request: Request,
        body: CompleteTaskRewardBody | None = None,
        device: Device = Depends(require_agent_device),
        db: Session = Depends(get_db),
    ) -> TaskRewardSchema:
        task = (
            db.query(TaskRewardModel)
            .filter(
                TaskRewardModel.id == task_id,
                TaskRewardModel.device_id == device.id,
            )
            .first()
        )
        if not task:
            raise HTTPException(status_code=404, detail="Không tìm thấy nhiệm vụ.")

        now = utc_now()
        old_status = task.status
        task.status = "submitted"
        task.completed_at = now
        if body and body.childNote:
            task.child_note = body.childNote.strip()
        record_audit_log(
            db,
            device_id=device.id,
            actor=f"Bé {device.child_name}",
            actor_ip=_client_ip(request),
            action="task_reward_submitted",
            old_value={"status": old_status},
            new_value={"status": "submitted"},
            details={
                "taskId": task.id,
                "title": task.title,
                "rewardMinutes": task.reward_minutes,
                "childNote": task.child_note,
                "summary": f"Bé {device.child_name} báo đã hoàn thành “{task.title}” — chờ duyệt +{task.reward_minutes} phút.",
            },
        )
        device.policy_version += 1
        db.commit()

        snapshot = build_state_snapshot(db, device, cfg, ws_hub=ws_hub)
        await ws_hub.broadcast_to_parents(
            device.id, "device:snapshot", snapshot.model_dump()
        )
        return TaskRewardSchema(
            id=task.id,
            deviceId=task.device_id,
            title=task.title,
            description=task.description or "",
            rewardMinutes=int(task.reward_minutes),
            status="submitted",
            childNote=task.child_note,
            createdAt=utc_iso(task.created_at),
            completedAt=utc_iso(task.completed_at) if task.completed_at else None,
            approvedAt=utc_iso(task.approved_at) if task.approved_at else None,
        )

    @app.post("/api/v1/agent-sync/requests", response_model=ChildRequestSchema)
    async def submit_agent_request_to_server(
        body: SubmitChildRequestBody,
        device: Device = Depends(require_agent_device),
        db: Session = Depends(get_db),
    ) -> ChildRequestSchema:
        req = ChildRequestModel(
            id=f"req-{uuid.uuid4().hex[:10]}",
            device_id=device.id,
            req_type=body.type,
            title=body.title,
            reason=body.reason,
            sender=f"Bé {device.child_name}",
            timestamp_label="Vừa xong",
            status="pending",
            minutes_delta=body.minutesDelta,
            icon_type="stopwatch" if body.type == "extra_time" else "puzzle",
        )
        db.add(req)
        db.commit()

        schema = ChildRequestSchema(
            id=req.id,
            type=req.req_type,  # type: ignore[arg-type]
            title=req.title,
            reason=req.reason,
            sender=req.sender,
            timestamp=req.timestamp_label,
            status="pending",
            minutesDelta=req.minutes_delta,
            iconType=req.icon_type,  # type: ignore[arg-type]
        )
        await ws_hub.broadcast_to_parents(
            device.id, "request:created", schema.model_dump()
        )
        return schema

    @app.post("/api/v1/agent-sync/commands/{command_id}/ack")
    async def ack_agent_command(
        command_id: str,
        body: CommandAckBody,
        device: Device = Depends(require_agent_device),
        db: Session = Depends(get_db),
    ) -> dict[str, Any]:
        cmd = (
            db.query(RemoteCommandModel)
            .filter(
                RemoteCommandModel.id == command_id,
                RemoteCommandModel.device_id == device.id,
            )
            .first()
        )
        if not cmd:
            raise HTTPException(status_code=404, detail="Không tìm thấy lệnh.")

        cmd.status = body.status
        cmd.acked_at = utc_now()
        db.commit()

        ack_payload = {
            "commandId": command_id,
            "deviceId": device.id,
            "status": body.status,
            "appliedAt": body.appliedAt,
        }
        ws_hub.resolve_command_ack(command_id, ack_payload)
        await ws_hub.broadcast_to_parents(device.id, "command:ack", ack_payload)
        return ack_payload

    # === 5. WebSockets: Parent UI (/ws) & Agent Service (/ws/agent/{device_id}) ===

    @app.websocket("/ws")
    async def parent_websocket(
        websocket: WebSocket,
        deviceId: str = Query(default=""),
    ) -> None:
        await websocket.accept()
        bound_device_id = deviceId
        await ws_hub.register_parent(bound_device_id, websocket)

        async def _send_current_status(target_device_id: str) -> None:
            if not target_device_id:
                return
            try:
                with dbm.SessionLocal() as db:
                    dev = db.query(Device).filter(Device.id == target_device_id).first()
                    if not dev:
                        return
                    paired = is_device_paired(db, dev)
                    eff_online = compute_effective_agent_online(
                        db, dev, paired=paired, ws_hub=ws_hub
                    )
                    last_seen_txt = (
                        _format_last_seen(dev.last_seen_at) if paired else "Chưa ghép đôi"
                    )
                await websocket.send_json(
                    {
                        "type": "agent:status",
                        "payload": {
                            "deviceId": target_device_id,
                            "online": eff_online,
                            "paired": paired,
                            "lastSeenAt": last_seen_txt,
                        },
                    }
                )
            except Exception:
                pass

        await _send_current_status(bound_device_id)
        try:
            while True:
                raw = await websocket.receive_text()
                try:
                    frame = json.loads(raw)
                except Exception:
                    continue

                frame_type = frame.get("type")
                if frame_type == "ping":
                    await websocket.send_json({"type": "pong", "ts": frame.get("ts")})
                elif frame_type == "auth:subscribe":
                    payload = frame.get("payload") or {}
                    token = payload.get("token")
                    next_device_id = payload.get("deviceId") or bound_device_id
                    if token:
                        try:
                            claims = decode_access_token(str(token), cfg)
                            if claims.get("role") not in ("parent", "child-view", "admin"):
                                await websocket.close(code=4003, reason="Forbidden")
                                return
                        except HTTPException:
                            await websocket.close(code=4001, reason="Unauthorized")
                            return
                    await ws_hub.rebind_parent(
                        bound_device_id, str(next_device_id), websocket
                    )
                    bound_device_id = str(next_device_id)
                    await _send_current_status(bound_device_id)
        except WebSocketDisconnect:
            pass
        finally:
            await ws_hub.unregister_parent(bound_device_id, websocket)

    @app.websocket("/ws/agent/{device_id}")
    async def agent_websocket(
        websocket: WebSocket,
        device_id: str,
        token: str | None = Query(default=None),
    ) -> None:
        auth_header = websocket.headers.get("authorization")
        raw_token = token
        if not raw_token and auth_header and auth_header.lower().startswith("bearer "):
            raw_token = auth_header.split(" ", 1)[1].strip()

        if not raw_token:
            await websocket.close(code=4001, reason="Missing agent token")
            return

        try:
            claims = decode_access_token(raw_token, cfg)
            if claims.get("role") != "agent" or str(claims.get("sub")) != device_id:
                await websocket.close(code=4003, reason="Invalid agent claims")
                return
        except HTTPException:
            await websocket.close(code=4001, reason="Unauthorized")
            return

        with dbm.SessionLocal() as db:
            if is_device_revoked(db, device_id):
                await websocket.close(code=4003, reason="Device revoked")
                return

        await websocket.accept()
        await ws_hub.register_agent(device_id, websocket)

        with dbm.SessionLocal() as db:
            dev = db.query(Device).filter(Device.id == device_id).first()
            if dev:
                dev.online = True
                dev.last_seen_at = utc_now()
                db.commit()

        await ws_hub.broadcast_to_parents(
            device_id,
            "agent:status",
            {"deviceId": device_id, "online": True, "lastSeenAt": "Vừa xong"},
        )

        try:
            while True:
                raw = await websocket.receive_text()
                try:
                    frame = json.loads(raw)
                except Exception:
                    continue

                ftype = frame.get("type")
                if ftype == "ping":
                    await websocket.send_json({"type": "pong", "ts": frame.get("ts")})
                elif ftype == "command:ack":
                    payload = frame.get("payload") or {}
                    cmd_id = str(payload.get("commandId") or "")
                    if cmd_id:
                        with dbm.SessionLocal() as db:
                            cmd = (
                                db.query(RemoteCommandModel)
                                .filter(
                                    RemoteCommandModel.id == cmd_id,
                                    RemoteCommandModel.device_id == device_id,
                                )
                                .first()
                            )
                            if cmd:
                                cmd.status = str(payload.get("status") or "acked")
                                cmd.acked_at = utc_now()
                                db.commit()
                        ws_hub.resolve_command_ack(cmd_id, payload)
                        await ws_hub.broadcast_to_parents(
                            device_id, "command:ack", payload
                        )
        except WebSocketDisconnect:
            pass
        finally:
            await ws_hub.unregister_agent(device_id, websocket)
            if not ws_hub.has_agent(device_id):
                last_seen_txt = "Ngoại tuyến"
                with dbm.SessionLocal() as db:
                    dev = db.query(Device).filter(Device.id == device_id).first()
                    if dev:
                        dev.online = False
                        db.commit()
                        last_seen_txt = _format_last_seen(dev.last_seen_at)
                await ws_hub.broadcast_to_parents(
                    device_id,
                    "agent:status",
                    {
                        "deviceId": device_id,
                        "online": False,
                        "lastSeenAt": last_seen_txt,
                    },
                )

    return app


app = create_server_app()

if __name__ == "__main__":
    import uvicorn

    settings = get_server_settings()
    uvicorn.run(
        "ogk_server.main:app",
        host=settings.host,
        port=settings.port,
        reload=False,
    )
