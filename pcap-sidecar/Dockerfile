FROM alpine:3.20
RUN apk add --no-cache tcpdump libcap
ENTRYPOINT ["/usr/bin/tcpdump"]
CMD ["--help"]
