FROM node:22-alpine
WORKDIR /app
COPY package.json index.mjs ./
RUN npm install --omit=dev
ENV PORT=8080
EXPOSE 8080
CMD ["node", "index.mjs"]
