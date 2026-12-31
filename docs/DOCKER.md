# Using Nerva Docker Image

- Pull the official Nerva Docker image from Docker Hub:
    ```bash
    docker pull sn1f3rt/nerva
    ```

- Create network bridge so that containers can communicate.
    ```bash
    docker network create --driver bridge nerva
    ```

- Start the daemon.
    ```bash
    docker run -d --rm --name nerva-daemon \
    --net=nerva \
    -v daemon:/data \
    -p 17565:17565 \
    sn1f3rt/nerva \
    --p2p-bind-ip=0.0.0.0 \
    --rpc-bind-ip=0.0.0.0 \
    --restricted-rpc \
    --data-dir=/data \
    --confirm-external-bind \
    --non-interactive
    ```

    Only the peer-to-peer (P2P) port is published to the host. The wallet
    connects to the daemon RPC over the shared Docker bridge, so the
    RPC port does not need to be published. Keep the bridge limited to
    trusted containers. The external-bind confirmation allows RPC
    binding; it does not authenticate clients. Restricted RPC is not
    authentication either. Do not publish unrestricted daemon RPC to the
    public Internet.

- Start the CLI wallet.
    ```bash
    docker run --rm -it --name nerva-wallet \
    --net=nerva \
    -v wallet:/data \
    --entrypoint nerva-wallet-cli \
    sn1f3rt/nerva \
    --daemon-address nerva-daemon:17566
    ```
