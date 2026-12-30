FROM eclipse-temurin:21-jdk AS build
WORKDIR /src
COPY . .
RUN chmod +x mvnw && ./mvnw -B clean install -DskipTestsuite -DskipExamples -DskipTests \
    && ./mvnw -B -f quarkus/pom.xml clean install -DskipTests \
    && mkdir /dist \
    && tar -xzf quarkus/dist/target/keycloak-*.tar.gz -C /dist --strip-components=1

FROM eclipse-temurin:21-jre
WORKDIR /opt/keycloak
COPY --from=build --chown=1000:0 /dist/ ./
USER 1000
ENTRYPOINT ["/opt/keycloak/bin/kc.sh"]
