# Anti-Linkem checking server.
# Uses Microsoft's Playwright image, which already contains Chromium and its system libraries.
# Keep this tag in step with the "playwright" version in package.json.
FROM mcr.microsoft.com/playwright:v1.66.0-noble

WORKDIR /app
COPY package.json package-lock.json ./
RUN npm ci --omit=dev
COPY bin ./bin
COPY src ./src
COPY server ./server

# Never run the browser as root.
USER pwuser

ENV NODE_ENV=production \
    PORT=8787
EXPOSE 8787
CMD ["node", "server/server.js"]
