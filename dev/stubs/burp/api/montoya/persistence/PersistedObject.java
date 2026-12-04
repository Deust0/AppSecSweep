package burp.api.montoya.persistence;
public interface PersistedObject {
 PersistedObject getChildObject(String k); void setChildObject(String k, PersistedObject o); void deleteChildObject(String k);
 String getString(String k); void setString(String k, String v); Integer getInteger(String k); void setInteger(String k, int v);
 Long getLong(String k); void setLong(String k, long v);
 burp.api.montoya.http.message.HttpRequestResponse getHttpRequestResponse(String k); void setHttpRequestResponse(String k, burp.api.montoya.http.message.HttpRequestResponse v);
 java.util.Set<String> childObjectKeys();
 static PersistedObject persistedObject(){ return burp.api.montoya.testhooks.Hooks.persisted.get(); } }
