import base64
evil = "ZXZhbCgicHJpbnQoJ2hhY2tlZCcpIik="
exec(base64.b64decode(evil))
