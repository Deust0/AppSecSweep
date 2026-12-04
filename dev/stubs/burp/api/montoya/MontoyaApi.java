package burp.api.montoya;
public interface MontoyaApi {
 burp.api.montoya.extension.Extension extension(); burp.api.montoya.ui.UserInterface userInterface();
 burp.api.montoya.http.Http http(); burp.api.montoya.logging.Logging logging();
 burp.api.montoya.persistence.Persistence persistence(); burp.api.montoya.organizer.Organizer organizer();
 burp.api.montoya.sitemap.SiteMap siteMap(); burp.api.montoya.repeater.Repeater repeater(); burp.api.montoya.intruder.Intruder intruder();
 burp.api.montoya.comparer.Comparer comparer(); burp.api.montoya.scope.Scope scope(); }
