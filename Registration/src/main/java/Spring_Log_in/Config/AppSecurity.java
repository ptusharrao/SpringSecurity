package Spring_Log_in.Config;

import Spring_Log_in.Filter.AppFilter;
import Spring_Log_in.Service.CustomerService;
import lombok.SneakyThrows;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.security.authentication.AuthenticationManager;
import org.springframework.security.authentication.dao.DaoAuthenticationProvider;
import org.springframework.security.config.annotation.authentication.configuration.AuthenticationConfiguration;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.annotation.web.configuration.EnableWebSecurity;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.web.authentication.UsernamePasswordAuthenticationFilter;

@Configuration
@EnableWebSecurity
public class AppSecurity {


    @Autowired
    private CustomerService customerService;
    @Autowired
    private AppFilter appFilter;


    //load the user record and give it to the auth manager
    //Jab hum username & password ke sath database check karna chahte hain (instead of LDAP ya in-memory), tab hum DaoAuthenticationProvider use karte hain.
    //Ye internally UserDetailsService ko call karta hai.
    @Bean
    public DaoAuthenticationProvider authProvider(){

        //AuthenticationManager check karta hai kaunsa provider is token ko handle karega.
        //Agar token UsernamePasswordAuthenticationToken type ka hai, toh request DaoAuthenticationProvider
        // ko forward kar di jati hai.

        //Ab yaha actual validation hota hai:
        //DaoAuthenticationProvider ke paas ek UserDetailsService hota hai (jisme hum database se
        // user load karte hai by username/email).
        //UserDetailsService.loadUserByUsername(username) call hota hai → DB se user ka data fetch hota hai.
        //Fir password ko PasswordEncoder se match karta hai (jo user ne diya vs jo DB mai encrypted hai).
        //Agar match ho gaya → authentication success.
        //Agar fail hua → exception throw hota hai.
        DaoAuthenticationProvider authProvider = new DaoAuthenticationProvider();
        authProvider.setPasswordEncoder(pwdEncoder());
        //setUserDetailsService(customerService)
        //Ye Spring Security ko batata hai ki user ko database (ya kisi source) se kaise fetch karna hai.
        //customerService ek aapka service class hai jo UserDetailsService ko implement karta hai.
        //Jab user login karega (username/password bhejega), to Spring Security internally bolega:
        //👉 "CustomerService, jaa ke mujhe is username ka record dhoond ke la."
        authProvider.setUserDetailsService(customerService);
        return authProvider;
    }
//AuthenticationManager
//Sabse pehle request AuthenticationManager ke pass jata hai.
//Ye ek orchestrator ki tarah hota hai – khud validation nahi karta, balki alag-alag AuthenticationProvider ko call karta hai.
//
//Spring Boot by default ProviderManager ka use karta hai jo internally ek ya multiple AuthenticationProvider rakhta hai.
    @Bean
    @SneakyThrows
    public AuthenticationManager authManager(AuthenticationConfiguration configuration){
        return configuration.getAuthenticationManager();
    }

    @Bean
    public BCryptPasswordEncoder pwdEncoder(){
        return new BCryptPasswordEncoder();
    }

    @Bean
    @SneakyThrows
    public SecurityFilterChain security(HttpSecurity http){

        http.authorizeHttpRequests((req)->{
              req.requestMatchers("/register","/login")
                      .permitAll()
                      .anyRequest()
                      .authenticated();
        })
        .addFilterBefore(appFilter, UsernamePasswordAuthenticationFilter.class);
        return http.csrf().disable().build();
    }
}
