"""Python 跨语言互操作验收：requests + Authlib 走完 discovery、授权码 + PKCE、
token、JWKS 校验与 UserInfo。

运行方式见 README.md / docs/运行维护.md。脚本从环境变量读取：
ISSUER, CLIENT_ID, CLIENT_SECRET, REDIRECT_URI, USER_EMAIL, USER_PASSWORD。
"""

from __future__ import annotations

import base64
import hashlib
import os
import re
import secrets
import sys
from urllib.parse import parse_qs, urlencode, urljoin, urlparse

import requests
from authlib.jose import jwt


def require(name: str) -> str:
    value = os.environ.get(name, "").strip()
    if not value:
        raise RuntimeError(f"missing required environment variable: {name}")
    return value


def pkce_challenge(verifier: str) -> str:
    digest = hashlib.sha256(verifier.encode("ascii")).digest()
    return base64.urlsafe_b64encode(digest).rstrip(b"=").decode("ascii")


def follow_to_callback(session: requests.Session, start: str, redirect_uri: str) -> str:
    """沿服务端 303 链前进到依赖方回调，返回最终 URL。"""
    current = start
    callback_path = urlparse(redirect_uri).path
    for _ in range(8):
        parsed = urlparse(current)
        if parsed.path == callback_path:
            return current
        response = session.get(current, allow_redirects=False, timeout=15)
        location = response.headers.get("Location")
        if not location:
            break
        current = urljoin(current, location)
    raise RuntimeError(f"did not reach callback: {current}")


def main() -> int:
    issuer = require("ISSUER").rstrip("/")
    client_id = require("CLIENT_ID")
    client_secret = require("CLIENT_SECRET")
    redirect_uri = require("REDIRECT_URI")
    email = require("USER_EMAIL")
    password = require("USER_PASSWORD")

    session = requests.Session()
    discovery = session.get(
        f"{issuer}/.well-known/openid-configuration", timeout=15
    )
    discovery.raise_for_status()
    metadata = discovery.json()
    if metadata.get("issuer") != issuer:
        raise RuntimeError(f"discovery issuer mismatch: {metadata.get('issuer')}")

    state = secrets.token_urlsafe(24)
    nonce = secrets.token_urlsafe(24)
    verifier = secrets.token_urlsafe(48)
    auth_params = {
        "client_id": client_id,
        "redirect_uri": redirect_uri,
        "response_type": "code",
        "scope": "openid profile email",
        "state": state,
        "nonce": nonce,
        "code_challenge": pkce_challenge(verifier),
        "code_challenge_method": "S256",
    }
    authorization_url = metadata["authorization_endpoint"] + "?" + urlencode(auth_params)

    authorize = session.get(authorization_url, allow_redirects=False, timeout=15)
    if authorize.status_code not in (301, 302, 303, 307, 308):
        raise RuntimeError(f"authorize did not redirect: {authorize.status_code}")
    interaction_url = urljoin(issuer, authorize.headers["Location"])
    if urlparse(interaction_url).path.startswith("/interaction/"):
        login_page = session.get(interaction_url, timeout=15)
        login_page.raise_for_status()
        form_action = re.search(
            r'<form\b[^>]*\baction=["\']([^"\']+)["\'][^>]*>', login_page.text, re.I
        )
        csrf = re.search(
            r'name="_csrf"[^>]*value=["\']([^"\']*)["\']', login_page.text, re.I
        )
        if not form_action or not csrf:
            raise RuntimeError("login form action/csrf not found")
        action_url = urljoin(interaction_url, form_action.group(1))
        login = session.post(
            action_url,
            data={"_csrf": csrf.group(1), "email": email, "password": password},
            allow_redirects=False,
            timeout=15,
        )
        if login.status_code not in (301, 302, 303, 307, 308):
            raise RuntimeError(f"login POST did not redirect: {login.status_code}")
        start = urljoin(action_url, login.headers["Location"])
    else:
        start = interaction_url

    callback_url = follow_to_callback(session, start, redirect_uri)
    callback_params = parse_qs(urlparse(callback_url).query)
    code = callback_params.get("code", [None])[0]
    if not code:
        raise RuntimeError(f"authorization code missing: {callback_params}")
    if callback_params.get("state", [None])[0] != state:
        raise RuntimeError("state mismatch")
    if callback_params.get("error"):
        raise RuntimeError(f"authorization error: {callback_params['error'][0]}")

    token_response = session.post(
        metadata["token_endpoint"],
        data={
            "grant_type": "authorization_code",
            "code": code,
            "redirect_uri": redirect_uri,
            "code_verifier": verifier,
            "client_id": client_id,
        },
        auth=(client_id, client_secret),
        timeout=15,
    )
    token_response.raise_for_status()
    tokens = token_response.json()
    if not tokens.get("id_token") or not tokens.get("access_token"):
        raise RuntimeError("token response missing tokens")

    jwks_response = session.get(metadata["jwks_uri"], timeout=15)
    jwks_response.raise_for_status()
    jwks = jwks_response.json()
    claims = jwt.decode(
        tokens["id_token"],
        jwks,
        claims_options={
            "iss": {"essential": True, "value": issuer},
            "aud": {"essential": True, "value": client_id},
            "exp": {"essential": True},
        },
    )
    claims.validate()
    if claims.get("nonce") != nonce:
        raise RuntimeError("ID Token nonce mismatch")

    userinfo = session.get(
        metadata["userinfo_endpoint"],
        headers={"Authorization": f"Bearer {tokens['access_token']}"},
        timeout=15,
    )
    userinfo.raise_for_status()
    profile = userinfo.json()
    if not profile.get("sub") or profile.get("email") != email:
        raise RuntimeError(f"UserInfo mismatch: {profile}")

    print("test:interop (python) OK — discovery/authorize/login/PKCE/token/JWKS/userinfo")
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except Exception as error:  # noqa: BLE001 - CLI 只需输出失败原因并以非零码退出
        print(f"test:interop (python) FAILED: {error}", file=sys.stderr)
        sys.exit(1)
