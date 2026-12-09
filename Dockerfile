FROM node:24-alpine
WORKDIR /app
COPY package.json ./
COPY server.mjs ./
COPY public ./public
EXPOSE 3000
ENV NODE_ENV=production
CMD ["node", "server.mjs"]
