package Spring_Log_in.Filter;

import Spring_Log_in.Service.CustomerService;
import Spring_Log_in.Service.JwtService;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.context.SecurityContext;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.security.web.authentication.WebAuthenticationDetailsSource;
import org.springframework.stereotype.Component;
import org.springframework.web.filter.OncePerRequestFilter;

import java.io.IOException;

@Component
public class AppFilter extends OncePerRequestFilter {

    @Autowired
    private JwtService jwtService;

    @Autowired
    private CustomerService customerService;

    @Override
    protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response, FilterChain filterChain) throws ServletException, IOException {
        String header = request.getHeader("Authorization");

        String token = null;
        String username=null;

        if(header!= null && header.startsWith("Bearer ")){
           token = header.substring(7);
            username = jwtService.extractUsername(token);
        }

        if(username!=null && SecurityContextHolder.getContext().getAuthentication()==null){

            UserDetails userDetails = customerService.loadUserByUsername(username);
            Boolean isValid = jwtService.validateToken(token, userDetails);
            if(isValid){
                UsernamePasswordAuthenticationToken authtoken = new
                        UsernamePasswordAuthenticationToken(userDetails,null,userDetails.getAuthorities());
                //Ye Spring Security ka ek Authentication object hai jo user ki identity (username, roles) ko represent karta hai.
                //Normally jab hum login form use karte hain (username + password), tab Spring Security is class ka object banata hai internally.

                //Agar UsernamePasswordAuthenticationToken banake SecurityContextHolder me set nahi karoge,
                //to Spring Security hamesha sochega ki request anonymous user se aayi hai → aur secured APIs ke liye 403 Forbidden de dega.

                authtoken.setDetails(new WebAuthenticationDetailsSource().buildDetails(request));
                SecurityContextHolder.getContext().setAuthentication(authtoken);
            }
        }

        filterChain.doFilter(request,response);
    }
}
