FROM rust:1.94-trixie

RUN apt-get update \
    && apt-get install --no-install-recommends -y \
       eatmydata \
    && eatmydata apt-get -y dist-upgrade \
    && eatmydata apt-get install --no-install-recommends -y \
       build-essential \
       bash \
       ca-certificates \
       clang \
       curl \
       emscripten \
       hunspell \
       libclang-dev \
       libssl-dev \
       llvm \
       pkg-config \
       syslog-ng \
       sudo \
    && eatmydata apt -y autoremove \
    && eatmydata apt clean \
    && rm -rf /var/lib/apt/lists/*

ARG UID
RUN useradd -m -u $UID satoshi
USER satoshi
WORKDIR /home/satoshi

RUN rustup component add clippy-preview \
 && rustup component add rustfmt

