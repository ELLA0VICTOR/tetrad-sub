# Run Exposure Stage 4

From this directory, build and start the service with Docker.

```sh
docker build -t exposure-stage-4 . && docker run --name exposure-stage-4 -e PORT=8080 -p 127.0.0.1:8080:8080 exposure-stage-4
```

The readiness endpoint is `GET /health`. Initialize the fleet through `POST /_test/reset`
or transfer a stage 1, 2 or 3 export through `POST /_test/import`.
`GET /exposures`, `GET /summary` and `GET /deployments/{deployment_id}` accept
`as_of` to read the state at the end of a day. After importing from stage 1 or 2,
historical reads start at the last day accepted by that service.
Open `http://127.0.0.1:8080/dashboard` and enter the fleet's ops token to view its exposures.
The image needs no network access after build. Its SQLite journal is in
`/data/exposure.sqlite3` inside the container. Use `docker start exposure-stage-4`
to start the same container again and retain its state.
