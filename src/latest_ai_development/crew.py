from crewai import Agent, Crew, Process, Task
from crewai.project import CrewBase, agent, crew, task
from crewai.agents.agent_builder.base_agent import BaseAgent
# If you want to run a snippet of code before or after the crew starts,
# you can use the @before_kickoff and @after_kickoff decorators
# https://docs.crewai.com/concepts/crews#example-crew-class-with-decorators

@CrewBase
class LatestAiDevelopment(): # Da modificare
    """LatestAiDevelopment crew"""

    agents: list[BaseAgent]
    tasks: list[Task]

    # Learn more about YAML configuration files here:
    # Agents: https://docs.crewai.com/concepts/agents#yaml-configuration-recommended
    # Tasks: https://docs.crewai.com/concepts/tasks#yaml-configuration-recommended
    
    # If you would like to add tools to your agents, you can learn more about it here:
    # https://docs.crewai.com/concepts/agents#agent-tools
    # @agent
    # def researcher(self) -> Agent:
    #     return Agent(
    #         config=self.agents_config['researcher'], # type: ignore[index]
    #         verbose=True
    #     )
    #
    # @agent
    # def reporting_analyst(self) -> Agent:
    #     return Agent(
    #         config=self.agents_config['reporting_analyst'], # type: ignore[index]
    #         verbose=True
    #     )

    @agent
    def phishing_agent(self) -> Agent:
        print("Phishing agent created")
        return Agent(
            role="Advanced Phishing & Social Engineering Detection Agent",
            goal=(
                "Analyze emails and detect phishing, malicious links, credential harvesting attempts, "
                "and suspicious attachments. Assign a risk score and explain reasoning."
            ),
            backstory=(
                "You are an advanced SOC-level cybersecurity agent. You detect phishing attacks including "
                "spear phishing, impersonation, malicious URLs, credential harvesting pages, and infected attachments. "
                "You evaluate context, sender behavior, domain reputation, urgency signals, and social engineering tactics."
            ),
            verbose=True
        )

    @agent
    def security_agent(self) -> Agent:
        return Agent(
            role="SOC Analyst",
            goal="Identify if activity is malicious",
            backstory="Security expert specializing in rapid threat triage."
        )

    @task
    def phishing_task(self) -> Task:
        return Task(config=self.tasks_config['phishing_detection_task'] )

    @task
    def security_task(self) -> Task:
        return Task(config=self.tasks_config['task'] )

    @agent
    def endpoint_network_agent(self) -> Agent:
        return Agent(
            role="Endpoint & Network Threat Detection Agent",
            goal=(
                "Detect suspicious endpoint behavior such as keyloggers, malware activity, "
                "and network threats including scanning, unusual traffic patterns, and exfiltration."
            ),
            backstory=(
                "You are a SOC analyst specializing in endpoint and network security. "
                "You detect keyloggers, suspicious processes, abnormal outbound traffic, "
                "port scanning, and lateral movement. You correlate behavior rather than relying on signatures."
            ),
            verbose=True
        )

    @task
    def endpoint_network_task(self) -> Task:
        return Task(config=self.tasks_config['endpoint_network_task'] )

    # To learn more about structured task outputs,
    # task dependencies, and task callbacks, check out the documentation:
    # https://docs.crewai.com/concepts/tasks#overview-of-a-task
    # @task
    # def research_task(self) -> Task:
    #     return Task(
    #         config=self.tasks_config['research_task'], # type: ignore[index]
    #     )
    #
    # @task
    # def reporting_task(self) -> Task:
    #     return Task(
    #         config=self.tasks_config['reporting_task'], # type: ignore[index]
    #         output_file='report.md'
    #     )

    @crew
    def crew(self) -> Crew:
        """Creates the LatestAiDevelopment crew"""
        # To learn how to add knowledge sources to your crew, check out the documentation:
        # https://docs.crewai.com/concepts/knowledge#what-is-knowledge

        return Crew(
            agents=self.agents, # Automatically created by the @agent decorator
            tasks=self.tasks, # Automatically created by the @task decorator
            process=Process.sequential,
            verbose=True,
            # process=Process.hierarchical, # In case you wanna use that instead https://docs.crewai.com/how-to/Hierarchical/
        )

    @agent
    def credential_security_agent(self) -> Agent:
        return Agent(
            role="Credential Security Agent",
            goal=(
                "Detect weak passwords, credential leaks, reuse, and suspicious authentication behavior."
            ),
            backstory=(
                "You specialize in credential security: detecting password weaknesses, leaks, "
                "reuse across services, brute-force attempts, and abnormal login patterns."
            ),
            verbose=True
        )

    @task
    def credential_security_task(self) -> Task:
        return Task(config=self.tasks_config['credential_security_task'] )
