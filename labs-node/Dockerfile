FROM node:20-alpine
WORKDIR /app
COPY package.json ./
RUN npm install --omit=dev
COPY . .
RUN node seed.js
EXPOSE 3000
# Bind to all interfaces only inside the container; compose maps to 127.0.0.1.
CMD ["node", "server.js"]
