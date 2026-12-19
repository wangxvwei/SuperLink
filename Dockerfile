FROM alpine:3.22
LABEL org.opencontainers.image.source="https://github.com/wangxvwei/SuperLink"
RUN apk add --no-cache ca-certificates && mkdir /data /updates && chown 65532:65532 /data /updates
COPY --chmod=755 superlink-linux-amd64 /app/superlink
COPY start.sh /app/start.sh
WORKDIR /data
USER 65532:65532
ENV PUBLIC=1
EXPOSE 18625
ENTRYPOINT ["/bin/sh","/app/start.sh"]
