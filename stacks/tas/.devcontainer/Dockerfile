FROM ubuntu:jammy

ARG USERNAME=ubuntu
ARG USER_UID=1001
ARG USER_GID=$USER_UID

RUN apt-get update && export DEBIAN_FRONTEND=noninteractive \
    && apt-get -y install sudo build-essential autoconf git ninja-build meson cmake cppcheck valgrind clang curl lldb llvm \
    iputils-ping gdb pkg-config zsh net-tools iproute2 libtool clang-format vim zsh python3 python3-pip libgmp-dev libnuma-dev \
    && apt-get autoremove -y && apt-get clean -y && rm -rf /var/lib/apt/lists/*

RUN groupadd --gid $USER_GID $USERNAME \
    && useradd --uid $USER_UID --gid $USER_GID -m $USERNAME \
    # [Optional] Add sudo support. Omit if you don't need to install software after connecting.
    && echo $USERNAME ALL=\(root\) NOPASSWD:ALL > /etc/sudoers.d/$USERNAME \
    && chmod 0440 /etc/sudoers.d/$USERNAME \
    && chsh --shell /bin/zsh $USERNAME

USER $USERNAME
WORKDIR /home/$USERNAME

# RUN sh -c "$(curl -fsLS chezmoi.io/get)" -- init --apply minhuw

SHELL ["/bin/bash", "-c"]
