package com.idsf;

import com.idsf.config.IdsfProperties;
import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;
import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.scheduling.annotation.EnableScheduling;

@SpringBootApplication
@EnableConfigurationProperties(IdsfProperties.class)
@EnableScheduling
public class IdsfApplication {

    public static void main(String[] args) {
        SpringApplication.run(IdsfApplication.class, args);
    }
}
