package Spring_Log_in.Controller;

import Spring_Log_in.Entity.Customer;
import Spring_Log_in.Service.CustomerService;
import Spring_Log_in.Service.JwtService;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.security.authentication.AuthenticationManager;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.Authentication;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RestController;

@RestController
public class CustomerController {

    @Autowired
    private CustomerService customerService;
    @Autowired
    private AuthenticationManager authManager;

    @Autowired
    private JwtService jwtService;


    @GetMapping("/welcome")
    public String welcome(){
        return "welcome to homepage";

    }
    @PostMapping("/login")
    public ResponseEntity<String> login(@RequestBody Customer customer){

        UsernamePasswordAuthenticationToken token = new
                UsernamePasswordAuthenticationToken(customer.getEmail(),customer.getPwd());
        Authentication authenticate = authManager.authenticate(token);
        boolean authenticated = authenticate.isAuthenticated();
        if (authenticated){

            String token1 = jwtService.generateToken(customer.getEmail());
            return new ResponseEntity<>(token1,HttpStatus.OK);
        }else{
            return new ResponseEntity<String>( "Failed", HttpStatus.BAD_REQUEST);
        }

    }

    @PostMapping("/register")
    public ResponseEntity<String> sendData(@RequestBody Customer customer) {

        String saveCustomer = customerService.saveCustomer(customer);

        return ResponseEntity.ok(saveCustomer);
    }
}