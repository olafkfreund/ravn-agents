# Build the portal and serve it with nginx, proxying the API/WebSocket to the
# control plane. Used by docker-compose.
FROM node:22-slim@sha256:c88745c2d38bc82ba20d2bdfdb18423b1d2b8968dbcfc6dbae140044ed14b31e AS build
WORKDIR /app
RUN corepack enable
COPY portal/package.json portal/pnpm-lock.yaml ./
RUN pnpm install --frozen-lockfile
COPY portal/ ./
RUN pnpm build

FROM nginx:alpine@sha256:25a0ee122bb000ec1286aa01f6dd34c8e01fb1a2c730e723398c513093cdc2c8
COPY docker/nginx.conf /etc/nginx/conf.d/default.conf
COPY --from=build /app/dist /usr/share/nginx/html
