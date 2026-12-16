# For any host that runs containers (Railway, Fly.io, a VPS…). Mount a persistent volume at /data.
FROM node:20-alpine
WORKDIR /app
COPY package.json server.js index.html ./
ENV NODE_ENV=production DATA_DIR=/data TRUST_PROXY=1 PORT=3000
RUN mkdir -p /data && chown node:node /data
USER node
EXPOSE 3000
HEALTHCHECK CMD wget -qO- http://127.0.0.1:3000/api/ping || exit 1
CMD ["node", "server.js"]
