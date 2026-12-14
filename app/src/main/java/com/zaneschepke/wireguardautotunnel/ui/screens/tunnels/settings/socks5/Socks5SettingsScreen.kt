
package com.zaneschepke.wireguardautotunnel.ui.screens.tunnels.settings.socks5

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Button
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.unit.dp
import com.zaneschepke.wireguardautotunnel.R
import com.zaneschepke.wireguardautotunnel.ui.LocalNavController
import com.zaneschepke.wireguardautotunnel.ui.common.label.GroupLabel
import com.zaneschepke.wireguardautotunnel.ui.common.textbox.CustomTextField
import com.zaneschepke.wireguardautotunnel.viewmodel.TunnelViewModel
import kotlinx.coroutines.launch
import org.orbitmvi.orbit.compose.collectAsState

@Composable
fun Socks5SettingsScreen(
    viewModel: TunnelViewModel,
) {
    val navController = LocalNavController.current
    val uiState by viewModel.collectAsState()
    val scope = rememberCoroutineScope()

    if (uiState.isLoading) return
    val tunnel = uiState.tunnel ?: return

    var host by rememberSaveable(tunnel.id) {
        mutableStateOf(tunnel.socks5Host.orEmpty())
    }
    var port by rememberSaveable(tunnel.id) {
        mutableStateOf(tunnel.socks5Port?.toString().orEmpty())
    }
    var username by rememberSaveable(tunnel.id) {
        mutableStateOf(tunnel.socks5Username.orEmpty())
    }
    var password by rememberSaveable(tunnel.id) {
        mutableStateOf(tunnel.socks5Password.orEmpty())
    }

    LaunchedEffect(
        tunnel.id,
        tunnel.socks5Host,
        tunnel.socks5Port,
        tunnel.socks5Username,
        tunnel.socks5Password,
    ) {
        host = tunnel.socks5Host.orEmpty()
        port = tunnel.socks5Port?.toString().orEmpty()
        username = tunnel.socks5Username.orEmpty()
        password = tunnel.socks5Password.orEmpty()
    }

    val parsedPort = port.toIntOrNull()

    val credentialsValid =
        (username.isEmpty() && password.isEmpty()) ||
            (
                username.isNotEmpty() &&
                    password.isNotEmpty() &&
                    username.toByteArray(Charsets.UTF_8).size <= 255 &&
                    password.toByteArray(Charsets.UTF_8).size <= 255
            )

    val socks5Valid =
        host.isNotBlank() &&
            parsedPort != null &&
            parsedPort in 1..65535 &&
            credentialsValid

    Column(
        horizontalAlignment = Alignment.Start,
        verticalArrangement = Arrangement.spacedBy(12.dp),
        modifier = Modifier
            .fillMaxWidth()
            .verticalScroll(rememberScrollState())
            .padding(bottom = 16.dp),
    ) {
        GroupLabel(
            stringResource(R.string.transport_socks5),
            modifier = Modifier.padding(horizontal = 16.dp),
        )

        Column(
            modifier = Modifier.padding(horizontal = 16.dp),
            verticalArrangement = Arrangement.spacedBy(12.dp),
        ) {
            CustomTextField(
                value = host,
                onValueChange = { host = it },
                modifier = Modifier.fillMaxWidth(),
                containerColor = MaterialTheme.colorScheme.surface,
                label = { Text(stringResource(R.string.socks5_host)) },
                singleLine = true,
            )

            CustomTextField(
                value = port,
                onValueChange = { port = it.filter(Char::isDigit).take(5) },
                modifier = Modifier.fillMaxWidth(),
                containerColor = MaterialTheme.colorScheme.surface,
                label = { Text(stringResource(R.string.socks5_port)) },
                keyboardOptions = KeyboardOptions(
                    keyboardType = KeyboardType.Number,
                ),
                singleLine = true,
            )

            CustomTextField(
                value = username,
                onValueChange = { username = it },
                modifier = Modifier.fillMaxWidth(),
                containerColor = MaterialTheme.colorScheme.surface,
                label = { Text(stringResource(R.string.username)) },
                singleLine = true,
            )

            CustomTextField(
                value = password,
                onValueChange = { password = it },
                modifier = Modifier.fillMaxWidth(),
                containerColor = MaterialTheme.colorScheme.surface,
                label = { Text(stringResource(R.string.password)) },
                visualTransformation = PasswordVisualTransformation(),
                singleLine = true,
            )

            Button(
                onClick = {
                    scope.launch {
                        viewModel.onSaveSocks5(
                            host = host,
                            port = parsedPort!!,
                            username = username,
                            password = password,
                        ).join()

                        navController.pop()
                    }
                },
                enabled = socks5Valid,
                modifier = Modifier.align(Alignment.End),
            ) {
                Text(stringResource(R.string.save))
            }
        }
    }
}
