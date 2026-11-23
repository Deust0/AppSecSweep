package com.blackcore.appsecsweep.util;

import java.util.*;

/** Parser/serializador JSON mínimo, sin dependencias externas. Conserva el orden de las claves. */
public final class Json {
    private Json() {}

    /** Número JSON guardado como texto para no perder precisión. */
    public record Num(String raw) {
        @Override public String toString() { return raw; }
    }

    /** JSON crudo que se inserta tal cual al serializar (para payloads no válidos a propósito). */
    public record Raw(String text) {}

    public static boolean looksLikeJson(String s) {
        if (s == null) return false;
        String t = s.trim();
        return (t.startsWith("{") && t.endsWith("}")) || (t.startsWith("[") && t.endsWith("]"));
    }

    public static Object parse(String s) {
        try {
            return parse0(s);
        } catch (StringIndexOutOfBoundsException | NumberFormatException e) {
            throw new IllegalArgumentException("JSON incompleto o inválido", e);
        }
    }

    private static Object parse0(String s) {
        Parser p = new Parser(s);
        p.ws();
        Object v = p.value();
        p.ws();
        if (p.i != s.length()) throw new IllegalArgumentException("Contenido extra al final del JSON en posición " + p.i);
        return v;
    }

    /** Límite de anidamiento: evita StackOverflowError con respuestas maliciosas. */
    public static final int MAX_DEPTH = 256;

    private static final class Parser {
        final String s; int i; int depth;
        Parser(String s) { this.s = s; }

        void ws() { while (i < s.length() && Character.isWhitespace(s.charAt(i))) i++; }

        Object value() {
            if (i >= s.length()) throw new IllegalArgumentException("JSON incompleto");
            char c = s.charAt(i);
            switch (c) {
                case '{': return object();
                case '[': return array();
                case '"': return string();
                case 't': expect("true"); return Boolean.TRUE;
                case 'f': expect("false"); return Boolean.FALSE;
                case 'n': expect("null"); return null;
                default: return number();
            }
        }

        void expect(String w) {
            if (!s.startsWith(w, i)) throw new IllegalArgumentException("Se esperaba " + w + " en posición " + i);
            i += w.length();
        }

        void enter() { if (++depth > MAX_DEPTH) throw new IllegalArgumentException("JSON demasiado anidado (> " + MAX_DEPTH + ")"); }

        Map<String, Object> object() {
            enter();
            Map<String, Object> m = new LinkedHashMap<>();
            i++; ws();
            if (s.charAt(i) == '}') { i++; depth--; return m; }
            while (true) {
                ws();
                String k = string();
                ws();
                if (s.charAt(i) != ':') throw new IllegalArgumentException("Se esperaba ':' en posición " + i);
                i++; ws();
                m.put(k, value());
                ws();
                char c = s.charAt(i++);
                if (c == '}') { depth--; return m; }
                if (c != ',') throw new IllegalArgumentException("Se esperaba ',' o '}' en posición " + (i - 1));
            }
        }

        List<Object> array() {
            enter();
            List<Object> l = new ArrayList<>();
            i++; ws();
            if (s.charAt(i) == ']') { i++; depth--; return l; }
            while (true) {
                ws();
                l.add(value());
                ws();
                char c = s.charAt(i++);
                if (c == ']') { depth--; return l; }
                if (c != ',') throw new IllegalArgumentException("Se esperaba ',' o ']' en posición " + (i - 1));
            }
        }

        String string() {
            if (s.charAt(i) != '"') throw new IllegalArgumentException("Se esperaba '\"' en posición " + i);
            i++;
            StringBuilder b = new StringBuilder();
            while (true) {
                char c = s.charAt(i++);
                if (c == '"') return b.toString();
                if (c == '\\') {
                    char e = s.charAt(i++);
                    switch (e) {
                        case 'n': b.append('\n'); break;
                        case 'r': b.append('\r'); break;
                        case 't': b.append('\t'); break;
                        case 'b': b.append('\b'); break;
                        case 'f': b.append('\f'); break;
                        case 'u': b.append((char) Integer.parseInt(s.substring(i, i + 4), 16)); i += 4; break;
                        default: b.append(e);
                    }
                } else b.append(c);
            }
        }

        Num number() {
            int st = i;
            while (i < s.length() && "+-0123456789.eE".indexOf(s.charAt(i)) >= 0) i++;
            if (st == i) throw new IllegalArgumentException("Valor JSON no válido en posición " + i);
            return new Num(s.substring(st, i));
        }
    }

    public static String write(Object o) {
        StringBuilder b = new StringBuilder();
        write(o, b);
        return b.toString();
    }

    @SuppressWarnings("unchecked")
    private static void write(Object o, StringBuilder b) {
        if (o == null) b.append("null");
        else if (o instanceof Raw r) b.append(r.text());
        else if (o instanceof String s) quote(s, b);
        else if (o instanceof Num || o instanceof Boolean || o instanceof Number) b.append(o);
        else if (o instanceof Map<?, ?> m) {
            b.append('{');
            boolean first = true;
            for (Map.Entry<String, Object> e : ((Map<String, Object>) m).entrySet()) {
                if (!first) b.append(',');
                first = false;
                quote(e.getKey(), b);
                b.append(':');
                write(e.getValue(), b);
            }
            b.append('}');
        } else if (o instanceof List<?> l) {
            b.append('[');
            for (int k = 0; k < l.size(); k++) {
                if (k > 0) b.append(',');
                write(l.get(k), b);
            }
            b.append(']');
        } else quote(o.toString(), b);
    }

    public static void quote(String s, StringBuilder b) {
        b.append('"');
        for (char c : s.toCharArray()) {
            switch (c) {
                case '"': b.append("\\\""); break;
                case '\\': b.append("\\\\"); break;
                case '\n': b.append("\\n"); break;
                case '\r': b.append("\\r"); break;
                case '\t': b.append("\\t"); break;
                default:
                    if (c < 0x20) b.append(String.format("\\u%04x", (int) c));
                    else b.append(c);
            }
        }
        b.append('"');
    }

    @SuppressWarnings("unchecked")
    public static Object deepCopy(Object o) {
        if (o instanceof Map<?, ?> m) {
            Map<String, Object> c = new LinkedHashMap<>();
            ((Map<String, Object>) m).forEach((k, v) -> c.put(k, deepCopy(v)));
            return c;
        }
        if (o instanceof List<?> l) {
            List<Object> c = new ArrayList<>();
            for (Object v : l) c.add(deepCopy(v));
            return c;
        }
        return o;
    }

    /** Recorre el JSON y devuelve la ruta de cada valor hoja (string, número, booleano, null). */
    @SuppressWarnings("unchecked")
    public static void leafPaths(Object o, List<Object> prefix, List<List<Object>> out) {
        if (o instanceof Map<?, ?> m) {
            for (Map.Entry<String, Object> e : ((Map<String, Object>) m).entrySet()) {
                List<Object> p = new ArrayList<>(prefix);
                p.add(e.getKey());
                leafPaths(e.getValue(), p, out);
            }
        } else if (o instanceof List<?> l) {
            // Solo el primer elemento de cada arreglo para no multiplicar pruebas
            if (!l.isEmpty()) {
                List<Object> p = new ArrayList<>(prefix);
                p.add(0);
                leafPaths(l.get(0), p, out);
            }
        } else {
            out.add(prefix);
        }
    }

    @SuppressWarnings("unchecked")
    public static Object get(Object root, List<Object> path) {
        Object cur = root;
        for (Object k : path) {
            if (k instanceof Integer idx) cur = ((List<Object>) cur).get(idx);
            else cur = ((Map<String, Object>) cur).get((String) k);
        }
        return cur;
    }

    /** Devuelve una copia del JSON con el valor reemplazado en la ruta indicada. */
    @SuppressWarnings("unchecked")
    public static Object with(Object root, List<Object> path, Object value) {
        Object copy = deepCopy(root);
        if (path.isEmpty()) return value;
        Object cur = copy;
        for (int k = 0; k < path.size() - 1; k++) {
            Object key = path.get(k);
            cur = key instanceof Integer idx ? ((List<Object>) cur).get(idx) : ((Map<String, Object>) cur).get((String) key);
        }
        Object last = path.get(path.size() - 1);
        if (last instanceof Integer idx) ((List<Object>) cur).set(idx, value);
        else ((Map<String, Object>) cur).put((String) last, value);
        return copy;
    }

    public static String pathToString(List<Object> path) {
        StringBuilder b = new StringBuilder();
        for (Object k : path) {
            if (k instanceof Integer idx) b.append('[').append(idx).append(']');
            else { if (b.length() > 0) b.append('.'); b.append(k); }
        }
        return b.toString();
    }

    public static String leafName(List<Object> path) {
        for (int k = path.size() - 1; k >= 0; k--) if (path.get(k) instanceof String s) return s;
        return "";
    }
}
