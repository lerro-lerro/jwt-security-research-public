FROM eclipse-temurin:17.0.2_8-jdk AS builder
WORKDIR /app
COPY App.java .
RUN javac App.java

FROM eclipse-temurin:17.0.2_8-jre
WORKDIR /app
COPY --from=builder /app/*.class .
CMD ["java", "App"]
