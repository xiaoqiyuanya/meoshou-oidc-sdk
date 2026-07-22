package cn.meoshou.oidc;

public final class UserInfo {
    private final String subject;
    private final String name;
    private final String picture;

    UserInfo(String subject, String name, String picture) {
        this.subject = subject;
        this.name = name;
        this.picture = picture;
    }

    public String subject() {
        return subject;
    }

    public String name() {
        return name;
    }

    public String picture() {
        return picture;
    }
}
