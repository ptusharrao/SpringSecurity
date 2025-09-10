    package Spring_Log_in.Service;

    import org.springframework.beans.factory.annotation.Value;
    import org.springframework.security.core.userdetails.UserDetails;
    import org.springframework.stereotype.Component;
    import org.springframework.stereotype.Service;

    import java.security.Key;
    import java.util.Date;
    import java.util.HashMap;
    import java.util.Map;
    import java.util.function.Function;
    import io.jsonwebtoken.SignatureAlgorithm;

    import io.jsonwebtoken.Claims;
    import io.jsonwebtoken.Jwts;


    import io.jsonwebtoken.io.Decoders;
    import io.jsonwebtoken.security.Keys;



    @Component
    public class JwtService {
        @Value("${jwt.secret}")
        private String SECRET;

        @Value("${jwt.expiration}")
        private long EXPIRATION_TIME;

        // 🔹 Extract username from token
        public String extractUsername(String token) {
            return extractClaim(token, Claims::getSubject);
        }

        // 🔹 Extract single claim
        public <T> T extractClaim(String token, Function<Claims, T> claimsResolver) {
            final Claims claims = extractAllClaims(token);
            return claimsResolver.apply(claims);
        }

        // 🔹 Generate token
        public String generateToken(String username) {
            Map<String, Object> claims = new HashMap<>();
            return createToken(claims, username);
        }

        // 🔹 Validate token
        public Boolean validateToken(String token, UserDetails userDetails) {
            final String username = extractUsername(token);
            return (username.equals(userDetails.getUsername()) && !isTokenExpired(token));
        }

        // 🔹 Check if expired
        private Boolean isTokenExpired(String token) {
            return extractExpiration(token).before(new Date());
        }

        private Date extractExpiration(String token) {
            return extractClaim(token, Claims::getExpiration);
        }

        // 🔹 Create Token
        private String createToken(Map<String, Object> claims, String username) {
            return Jwts.builder()
                    .setClaims(claims)
                    .setSubject(username)
                    .setIssuedAt(new Date(System.currentTimeMillis()))
                    .setExpiration(new Date(System.currentTimeMillis() + EXPIRATION_TIME))
                    .signWith(getSignKey(), SignatureAlgorithm.HS256)
                    .compact();
        }

        // 🔹 Decode secret key
        private Key getSignKey() {
            byte[] keyBytes = Decoders.BASE64.decode(SECRET);
            return Keys.hmacShaKeyFor(keyBytes);
        }

        // 🔹 Extract All Claims
        private Claims extractAllClaims(String token) {
            return Jwts.parserBuilder()
                    .setSigningKey(getSignKey())
                    .build()
                    .parseClaimsJws(token)
                    .getBody();
        }
    }
