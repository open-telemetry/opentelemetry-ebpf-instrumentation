ARG RUNTIME_IMAGE=mcr.microsoft.com/dotnet/aspnet:8.0.33@sha256:b14a41431d252c640aae69b52320e512050fc53bafcb5012b97ccb9ca173c2d5
FROM mcr.microsoft.com/dotnet/sdk:10.0-noble@sha256:aff8e56307cc2389d1b07d60a2d9512402361d445be6e24630e1edf89ae50bcd AS build
ARG FRAMEWORK=net8.0
WORKDIR /src
COPY internal/test/integration/components/dotnet_async/ ./
RUN dotnet publish -c Release -p:FixtureFramework=$FRAMEWORK -o /out
FROM ${RUNTIME_IMAGE}
WORKDIR /app
COPY --from=build /out .
ENTRYPOINT ["dotnet", "dotnetasync.dll"]
