package Spring_Log_in.Service;

import Spring_Log_in.Entity.Customer;
import Spring_Log_in.Repo.CustomerRepository;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.security.core.userdetails.User;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.security.core.userdetails.UserDetailsService;
import org.springframework.security.core.userdetails.UsernameNotFoundException;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
import org.springframework.stereotype.Service;

import java.util.Collections;

@Service
public class CustomerService implements UserDetailsService {

    @Autowired
    private CustomerRepository customerRepository;

    @Autowired
    private BCryptPasswordEncoder passwordEncoder;



    public String saveCustomer(Customer customer){

        String encode = passwordEncoder.encode(customer.getPwd());
        customer.setPwd(encode);


        customerRepository.save(customer);

        return "customer data has been saved";
    }

    @Override
    public UserDetails loadUserByUsername(String email) throws UsernameNotFoundException {

        Customer cus = customerRepository.findByEmail(email);

        return new User(cus.getEmail(),cus.getPwd(), Collections.emptyList());
    }
}
