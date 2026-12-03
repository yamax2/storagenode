FROM alpine AS builder

# The nginx release built from source: the mainline branch, which Alpine does
# not package. Left empty, the build looks up the current mainline version on
# nginx.org; the release workflow looks it up once and passes it, so the image
# and the bundle agree and a new release busts the layer cache. Alpine's nginx
# package is still installed below, for its configure arguments here and its
# layout in the final image; only the binary is replaced. The lookup is the same
# in bundle/Dockerfile and .github/workflows/release.yml.
ARG NGINX_VERSION=

WORKDIR /build

RUN apk --no-cache upgrade && \
    apk --no-cache add \
      build-base       \
      curl             \
      geoip-dev        \
      jansson-dev      \
      libxslt-dev      \
      openssl-dev      \
      pcre-dev         \
      perl-dev         \
      git              \
      nginx            \
      linux-headers    \
      gd-dev           \
      zlib-dev      && \
    if [ -z "$NGINX_VERSION" ]; then \
      NGINX_VERSION=$(curl -fsSL https://nginx.org/en/download.html | sed -n 's/.*Mainline version//p' | \
        grep -oE 'nginx-[0-9]+\.[0-9]+\.[0-9]+\.tar' | head -n1 | sed 's/^nginx-//; s/\.tar$//'); \
      [ -n "$NGINX_VERSION" ] || { echo "cannot find the nginx mainline version on nginx.org" >&2; exit 1; }; \
    fi && \
    echo "nginx $NGINX_VERSION" && \
    curl -fsSL -o nginx-${NGINX_VERSION}.tar.gz https://nginx.org/download/nginx-${NGINX_VERSION}.tar.gz && \
    tar -xf nginx-${NGINX_VERSION}.tar.gz && \
    mv nginx-${NGINX_VERSION} nginx && \
    git clone --recurse-submodules https://github.com/kjdev/nginx-auth-jwt.git && \
    git clone https://github.com/yamax2/nginx-dav-ext-module.git

RUN nginx_opt=$(nginx -V 2>&1 | tail -1 | sed -e "s/configure arguments://" -e "s| --add-dynamic-module=[^ ]*||g" -e "s| --with-pcre2||g") && \
    cd nginx                              && \
    ./configure ${nginx_opt}                 \
      --add-dynamic-module=../nginx-auth-jwt \
      --add-dynamic-module=../nginx-dav-ext-module \
      --with-cc-opt='-DNGX_HTTP_HEADERS'  && \
    make                                  && \
    mkdir -p /usr/lib/nginx/modules       && \
    cp objs/ngx_http_auth_jwt_module.so   /usr/lib/nginx/modules/ && \
    cp objs/ngx_http_dav_ext_module.so    /usr/lib/nginx/modules/ && \
    cp objs/nginx /usr/sbin/nginx         && \
    mkdir -p /etc/nginx/modules           && \
    echo 'load_module "/usr/lib/nginx/modules/ngx_http_auth_jwt_module.so";' > /etc/nginx/modules/auth_jwt.conf && \
    echo 'load_module "/usr/lib/nginx/modules/ngx_http_dav_ext_module.so";' > /etc/nginx/modules/dav_ext.conf   && \
    nginx -t

FROM alpine

RUN apk --no-cache upgrade     && \
    apk --no-cache add            \
      ca-certificates             \
      jansson                     \
      libxslt                     \
      pcre                        \
      nginx                    && \
    sed \
      -e 's/^user /#user /' \
      -e 's@^error_log .*$@error_log /dev/stderr warn;@' \
      -e 's@access_log .*;$@access_log /dev/stdout main;@' \
      -i /etc/nginx/nginx.conf && \
    mkdir -p /data/nginx/cache /data/files && \
    chown -R nginx:nginx /data

COPY --from=builder /usr/sbin/nginx /usr/sbin/nginx
COPY --from=builder /usr/lib/nginx/modules/ngx_http_auth_jwt_module.so /usr/lib/nginx/modules/ngx_http_auth_jwt_module.so
COPY --from=builder /usr/lib/nginx/modules/ngx_http_dav_ext_module.so /usr/lib/nginx/modules/ngx_http_dav_ext_module.so

COPY --from=builder /etc/nginx/modules/auth_jwt.conf /etc/nginx/modules/auth_jwt.conf
COPY --from=builder /etc/nginx/modules/dav_ext.conf /etc/nginx/modules/dav_ext.conf

COPY config/options.conf /etc/nginx/options.conf
COPY config/default.conf /etc/nginx/http.d/default.conf

USER nginx
CMD ["nginx", "-g", "daemon off;"]
