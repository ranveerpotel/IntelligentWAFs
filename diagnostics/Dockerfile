FROM node:20-alpine AS builder
WORKDIR /app
COPY package*.json ./
RUN npm ci --omit=dev

FROM node:20-alpine
WORKDIR /app
RUN addgroup -S waap && adduser -S waap -G waap
COPY --from=builder /app/node_modules ./node_modules
COPY src ./src
COPY package.json ./
RUN chown -R waap:waap /app
USER waap
EXPOSE 8002
HEALTHCHECK --interval=30s --timeout=5s CMD wget -qO- http://localhost:8002/health || exit 1
CMD ["node", "src/index.js"]
