# Example only: a deliberately weak Dockerfile.
FROM node:latest
ENV NODE_ENV=production DB_PASSWORD=changeme123
ADD https://example.test/tools/setup.sh /tmp/setup.sh
RUN curl -fsSL https://example.test/install.sh | bash
RUN mkdir -p /app/uploads && chmod 777 /app/uploads
WORKDIR /app
COPY . .
RUN npm install
EXPOSE 3000 22
CMD ["node", "server.js"]
