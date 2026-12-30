FROM maven:3.10.0-eclipse-temurin-21@sha256:1f4555322b25bc65c1ae2b87d0558047754ef766abf9bd8a0df8bd342d136eb5 AS javabuilder

WORKDIR /build

COPY pom.xml pom.xml
COPY src src/

RUN mvn --batch-mode package

FROM eclipse-temurin:21.0.10_7-jre@sha256:34a58218d838035428163eb35abb629944c5906d1bedcfef8bc8864cce11dfe5

EXPOSE 8080

COPY --from=javabuilder /build/target/javamysql-1.0.0.jar ./javamysql-1.0.0.jar

ENTRYPOINT ["java", "-jar", "javamysql-1.0.0.jar"]
