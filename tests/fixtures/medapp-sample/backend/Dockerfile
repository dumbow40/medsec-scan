FROM node:20
WORKDIR /app
COPY . .
RUN npm ci && npm run build
ENV JWT_SECRET=super-secret-jwt-key-2026
CMD ["node", "dist/main"]
