#!/usr/bin/env bash
# 导出 PostgreSQL 自定义格式快照；DATABASE_URL 仅用于连接，不打印到 stdout/stderr。
set -euo pipefail

if [[ -z "${DATABASE_URL:-}" ]]; then
  echo "错误: 必须设置 DATABASE_URL（格式 postgres://user:password@host:5432/db）。" >&2
  exit 1
fi

if ! command -v pg_dump >/dev/null 2>&1; then
  echo "错误: 未找到 pg_dump，请安装 PostgreSQL 客户端工具。" >&2
  exit 1
fi

BACKUP_DIR="${BACKUP_DIR:-./backups}"
mkdir -p "$BACKUP_DIR"

stamp="$(date -u +%Y%m%dT%H%M%SZ)"
target="$BACKUP_DIR/sso-idp-${stamp}.dump"

pg_dump --format=custom --no-owner --file "$target" "$DATABASE_URL"

if [[ ! -s "$target" ]]; then
  echo "错误: 备份文件为空或不存在: $target" >&2
  exit 1
fi

echo "备份完成: $target"
