package burp.api.montoya.persistence; public interface Preferences { String getString(String k); void setString(String k, String v); void deleteString(String k); }
