# 构建阶段：安装全部依赖（含 TypeScript），编译后裁掉开发依赖。
FROM node:22-bookworm-slim AS build
WORKDIR /app
COPY package.json package-lock.json ./
RUN npm ci
COPY tsconfig.json ./
COPY src ./src
RUN npm run build && npm prune --omit=dev

# 运行阶段：非 root 用户，仅保留运行时产物与资源目录。
FROM node:22-bookworm-slim AS runtime
ENV NODE_ENV=production
WORKDIR /app
RUN groupadd --system sso \
    && useradd --system --gid sso --home-dir /app --no-create-home sso \
    && mkdir -p /app/backups \
    && chown -R sso:sso /app
COPY --from=build --chown=sso:sso /app/node_modules ./node_modules
COPY --from=build --chown=sso:sso /app/dist ./dist
COPY --chown=sso:sso package.json package-lock.json ./
COPY --chown=sso:sso migrations ./migrations
COPY --chown=sso:sso src/templates ./src/templates
COPY --chown=sso:sso src/public ./src/public

USER sso
EXPOSE 8080
HEALTHCHECK --interval=30s --timeout=5s --start-period=20s --retries=3 \
  CMD node -e "fetch('http://127.0.0.1:' + (process.env.PORT || '8080') + '/health/ready').then((r) => process.exit(r.ok ? 0 : 1)).catch(() => process.exit(1))"
CMD ["node", "dist/server.js"]
