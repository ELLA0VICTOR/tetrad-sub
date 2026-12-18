# Run Exposure Stage 2

From this directory, build and start the service with Docker.

```sh
docker build -t exposure-stage-2 . && docker run --name exposure-stage-2 -e PORT=8080 -p 127.0.0.1:8080:8080 exposure-stage-2
```

The readiness endpoint is `GET /health`. Initialize the fleet through `POST /_test/reset`
or transfer a stage 1 or stage 2 export through `POST /_test/import`.
Open `http://127.0.0.1:8080/dashboard` and enter the fleet's ops token to view its exposures.
The image needs no network access after build. Its SQLite journal is in
`/data/exposure.sqlite3` inside the container. Use `docker start exposure-stage-2`
to start the same container again and retain its state.
