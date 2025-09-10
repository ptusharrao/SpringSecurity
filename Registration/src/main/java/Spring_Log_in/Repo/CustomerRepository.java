package Spring_Log_in.Repo;

import Spring_Log_in.Entity.Customer;
import org.springframework.data.jpa.repository.JpaRepository;

public interface CustomerRepository extends JpaRepository< Customer, Integer> {

    public Customer findByEmail(String email);
}
