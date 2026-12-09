ARG RUNTIME_IMAGE=mcr.microsoft.com/dotnet/aspnet:8.0.33@sha256:b14a41431d252c640aae69b52320e512050fc53bafcb5012b97ccb9ca173c2d5
FROM mcr.microsoft.com/dotnet/sdk:8.0@sha256:ff39a765f04619c8d146796fc09b38499ae5984f4a2a4c3a0a57d0022855daee AS build
ARG FRAMEWORK=net8.0
WORKDIR /src
COPY internal/test/integration/components/dotnet_async/ ./
RUN dotnet publish -c Release -p:FixtureFramework=$FRAMEWORK -o /out
FROM ${RUNTIME_IMAGE}
WORKDIR /app
COPY --from=build /out .
ENTRYPOINT ["dotnet", "dotnetasync.dll"]
