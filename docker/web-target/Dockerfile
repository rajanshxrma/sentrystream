# A real nginx server. The web_traffic generator fires real HTTP requests
# (benign and attack-shaped) at this container over a real socket; nginx
# really parses, routes, and logs every one of them.
FROM nginx:1.27-alpine

COPY nginx.conf /etc/nginx/nginx.conf
COPY html /usr/share/nginx/html

EXPOSE 80
