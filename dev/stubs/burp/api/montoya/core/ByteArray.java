package burp.api.montoya.core; public interface ByteArray { byte[] getBytes(); int length(); static ByteArray byteArray(byte... b){ return burp.api.montoya.testhooks.Hooks.bytes.apply(b); } }
