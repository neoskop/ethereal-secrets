FROM node:26.15.1-bookworm-slim@sha256:83b11e2ee6dd5f53333df2d3ac948dc22e66696cc9c9ab2070ec87edda58db4b
LABEL maintainer "devops@neoskop.de"

WORKDIR /home/node
COPY *.json ./
RUN chown -R node:node /home/node
USER node
RUN npm i
COPY src ./src
RUN mkdir -p ./tmp/localstorage && \
    mkdir ./tmp/sessionstorage && \
    npm run build

CMD ["npm","start"]
EXPOSE 8080 9229
