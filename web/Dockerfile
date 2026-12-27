# The web page of Ilves. Build it with 'npm run build' and 'npm run build:web' first.
FROM nginxinc/nginx-unprivileged:1.29-alpine@sha256:0c79d56aee561a1d81c63f00eee5fb5fe29279560cdc55e91425133104c7fbe6
COPY web/nginx.conf /etc/nginx/conf.d/default.conf
COPY dist-web/ /usr/share/nginx/html/
EXPOSE 8080
