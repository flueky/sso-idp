#!/usr/bin/env bash
# 从 pg_dump 自定义格式快照恢复到显式指定的目标数据库；必须显式 --confirm。
set -euo pipefail

usage() {
  echo "用法: $0 --dbname <postgres://user:password@host:5432/db> --file <备份文件> --confirm" >&2
  echo "警告: 恢复使用 --clean --if-exists，会先删除目标库中的同名对象，可能覆盖现有数据。" >&2
}

dbname=""
file=""
confirm=false

while [[ $# -gt 0 ]]; do
  case "$1" in
    --dbname)
      if [[ $# -lt 2 || -z "${2:-}" ]]; then
        echo "错误: --dbname 缺少取值。" >&2
        usage
        exit 1
      fi
      dbname="$2"
      shift 2
      ;;
    --file)
      if [[ $# -lt 2 || -z "${2:-}" ]]; then
        echo "错误: --file 缺少取值。" >&2
        usage
        exit 1
      fi
      file="$2"
      shift 2
      ;;
    --confirm)
      confirm=true
      shift
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      echo "错误: 未知参数 $1" >&2
      usage
      exit 1
      ;;
  esac
done

if [[ -z "$dbname" || -z "$file" ]]; then
  usage
  exit 1
fi

if [[ "$confirm" != "true" ]]; then
  echo "拒绝执行: 必须显式传入 --confirm 才会覆盖目标数据库。" >&2
  usage
  exit 1
fi

if [[ ! -f "$file" || ! -s "$file" ]]; then
  echo "错误: 备份文件不存在或为空: $file" >&2
  exit 1
fi

if ! command -v pg_restore >/dev/null 2>&1; then
  echo "错误: 未找到 pg_restore，请安装 PostgreSQL 客户端工具。" >&2
  exit 1
fi

echo "警告: 即将覆盖目标数据库中的同名对象，请确认已备份当前数据。" >&2
pg_restore --clean --if-exists --no-owner --dbname "$dbname" "$file"
echo "恢复完成。"
