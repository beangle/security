security
========

Beangle Security and Identity Library

## modules

* `core` - `org.beangle.security:beangle-security`
* `ids` - `org.beangle.security:beangle-ids`

## generate session's protobuf file

    wget -P ~/bin  https://maven.aliyun.com/repository/public/com/google/protobuf/protoc/4.36.0/protoc-4.36.0-linux-x86_64.exe
    chmod +x ~/bin/protoc-4.36.0-linux-x86_64.exe
    ~/bin/protoc-4.36.0-linux-x86_64.exe  --java_out=core/src/main/java -Icore/src/main/resources core/src/main/resources/org/beangle/security/session/protobuf/model.proto
