package me.gamerduck.alwaysauth.paper;

import com.mojang.authlib.services.MinecraftServicesDiscoveryService;
import com.mojang.authlib.services.response.discovery.Discovery;
import com.mojang.authlib.services.response.discovery.DiscoveryResponse;
import com.mojang.authlib.services.response.discovery.Endpoints;

import java.net.Proxy;
import java.util.function.Supplier;

/** Native discovery constructors for authlib 13. */
final class AuthlibBindings {
    private AuthlibBindings() {}

    static MinecraftServicesDiscoveryService replacement(MinecraftServicesDiscoveryService original,
            boolean servicesKeySetEnabled, Supplier<DiscoveryResponse> supplier) throws ReflectiveOperationException {
        var constructor = MinecraftServicesDiscoveryService.class
                .getDeclaredConstructor(Proxy.class, boolean.class, Supplier.class, String.class);
        constructor.setAccessible(true);
        return constructor.newInstance(original.getProxy(), servicesKeySetEnabled, supplier, original.getClientVersion());
    }

    static Discovery withSession(Discovery original, Endpoints session) {
        return new Discovery(original.product(), original.authentication(), session, original.player(),
                original.profiles(), original.telemetry(), original.signaling());
    }
}
