FROM node:18.5.0-slim
ENV CYPRESS_INSTALL_BINARY=0
ENV HUSKY=0
ENV REACT_APP_BACKEND_URL=http://localhost:8000/api
EXPOSE 4100
WORKDIR /app
COPY . .
RUN npm install --force --no-audit --no-fund
CMD ["npm", "start"]
