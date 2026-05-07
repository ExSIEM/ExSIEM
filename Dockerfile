FROM node:20-alpine AS builder
WORKDIR /app
COPY package*.json ./
RUN npm ci --production=false
COPY . .
RUN npm run build

FROM node:20-alpine AS production
WORKDIR /app
RUN apk add --no-cache dumb-init
COPY package*.json ./
RUN npm ci --production=true --ignore-scripts
COPY --from=builder /app/dist ./dist
COPY --from=builder /app/client/public ./client/public
EXPOSE 5000 5514/udp 5514/tcp 2055/udp 4739/udp
USER node
ENTRYPOINT ["dumb-init", "--"]
CMD ["node", "dist/index.js"]
