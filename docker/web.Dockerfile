# The page, served by nginx, which passes API calls on to the backend.
FROM nginx:1.27-alpine

COPY docker/nginx.conf /etc/nginx/conf.d/default.conf
COPY app/static/index.html /usr/share/nginx/html/index.html
COPY app/static /usr/share/nginx/html/static

EXPOSE 80
HEALTHCHECK --interval=10s --timeout=3s --retries=6 CMD ["wget", "-q", "-O", "/dev/null", "http://127.0.0.1/"]
