FROM ubuntu:22.04
ENV DEBIAN_FRONTEND=noninteractive
RUN apt-get update && apt-get install -y --no-install-recommends \
      openssh-client sshpass iproute2 iputils-ping
COPY attack.sh /attack.sh
RUN sed -i 's/\r$//' /attack.sh && chmod 755 /attack.sh
CMD ["sleep", "infinity"]
